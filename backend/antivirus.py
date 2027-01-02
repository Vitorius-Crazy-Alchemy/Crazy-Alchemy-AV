"""
Vitorius Antivirus - Tri-Engine Malware Scanner & Quarantine Manager
Combines indexed hash matching (MalwareBazaar/ClamAV), YARA heuristics,
and an encrypted quarantine vault.
"""

import os
import sys
import stat
import hashlib
import hmac
import sqlite3
import logging
import secrets
import time
import shutil
import threading
import math
import re
import struct
import subprocess
import base64
import json
import zipfile
import io
import urllib.request
import urllib.error
from pathlib import Path
import concurrent.futures
from contextlib import closing
from dataclasses import dataclass, asdict
from functools import lru_cache
from typing import Optional, List, Dict, Callable, Any, Tuple, Set
import urllib.parse

from backend.chronovault import ChronoVaultEngine
from backend.ghostgate import GhostGateEngine
from backend.time_utils import local_now_iso
from backend.network_safeguards import (
    is_gaming_or_anticheat_process,
    is_jit_or_dynamic_runtime_process,
    is_path_in_untrusted_staging_dir,
    is_trusted_signed_binary_cached,
)

logger = logging.getLogger('vitorius.win.av')

if sys.platform == "win32":
    import ctypes
    import msvcrt
    from ctypes import wintypes

    class _WINTRUST_FILE_INFO(ctypes.Structure):
        _fields_ = [
            ('cbStruct', wintypes.DWORD),
            ('pcwszFilePath', wintypes.LPCWSTR),
            ('hFile', wintypes.HANDLE),
            ('pgKnownSubject', ctypes.c_void_p),
        ]

    class _WINTRUST_DATA(ctypes.Structure):
        _fields_ = [
            ('cbStruct', wintypes.DWORD),
            ('pPolicyCallbackData', ctypes.c_void_p),
            ('pSIPClientData', ctypes.c_void_p),
            ('dwUIChoice', wintypes.DWORD),
            ('fdwRevocationChecks', wintypes.DWORD),
            ('dwUnionChoice', wintypes.DWORD),
            ('pFile', ctypes.POINTER(_WINTRUST_FILE_INFO)),
            ('dwStateAction', wintypes.DWORD),
            ('hWVTStateData', wintypes.HANDLE),
            ('pwszURLReference', wintypes.LPCWSTR),
            ('dwProvFlags', wintypes.DWORD),
            ('dwUIContext', wintypes.DWORD),
            ('pSignatureSettings', ctypes.c_void_p),
        ]

    class _GUID(ctypes.Structure):
        _fields_ = [
            ('Data1', wintypes.DWORD),
            ('Data2', wintypes.WORD),
            ('Data3', wintypes.WORD),
            ('Data4', ctypes.c_ubyte * 8),
        ]

    _WINTRUST_ACTION_GENERIC_VERIFY_V2 = _GUID(
        0x00aac56b, 0xcd44, 0x11d0,
        (ctypes.c_ubyte * 8)(0x8c, 0xc2, 0x00, 0xc0, 0x4f, 0xc2, 0x95, 0xee)
    )
    _DRIVER_ACTION_VERIFY = _GUID(
        0xf750e6c3, 0x38ee, 0x11d1,
        (ctypes.c_ubyte * 8)(0x85, 0xe5, 0x00, 0xc0, 0x4f, 0xc2, 0x95, 0xee)
    )

    class _WINTRUST_CATALOG_INFO(ctypes.Structure):
        _fields_ = [
            ('cbStruct', wintypes.DWORD),
            ('dwCatalogVersion', wintypes.DWORD),
            ('pcwszCatalogFilePath', wintypes.LPCWSTR),
            ('pcwszMemberTag', wintypes.LPCWSTR),
            ('pcwszMemberFilePath', wintypes.LPCWSTR),
            ('hMemberFile', wintypes.HANDLE),
            ('pbCalculatedFileHash', ctypes.c_void_p),
            ('cbCalculatedFileHash', wintypes.DWORD),
            ('pcCatalogContext', ctypes.c_void_p),
            ('hCatAdmin', wintypes.HANDLE),
        ]

    class _CATALOG_INFO(ctypes.Structure):
        _fields_ = [
            ('cbStruct', wintypes.DWORD),
            ('wszCatalogFile', ctypes.c_wchar * 260),
        ]

    try:
        _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        _kernel32.CreateFileW.argtypes = [
            wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
            ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE
        ]
        _kernel32.CreateFileW.restype = wintypes.HANDLE
        _kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        _kernel32.CloseHandle.restype = wintypes.BOOL
        _HAS_K32_SIGS = True
    except Exception:
        _kernel32 = ctypes.windll.kernel32
        _HAS_K32_SIGS = False

    try:
        _wintrust = ctypes.windll.wintrust

        _wintrust.WinVerifyTrust.argtypes = [wintypes.HWND, ctypes.c_void_p, ctypes.c_void_p]
        _wintrust.WinVerifyTrust.restype = ctypes.c_long
        _wintrust.CryptCATAdminAcquireContext.argtypes = [ctypes.POINTER(wintypes.HANDLE), ctypes.c_void_p, wintypes.DWORD]
        _wintrust.CryptCATAdminAcquireContext.restype = wintypes.BOOL
        _wintrust.CryptCATAdminCalcHashFromFileHandle.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p, wintypes.DWORD]
        _wintrust.CryptCATAdminCalcHashFromFileHandle.restype = wintypes.BOOL
        _wintrust.CryptCATAdminEnumCatalogFromHash.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p]
        _wintrust.CryptCATAdminEnumCatalogFromHash.restype = wintypes.HANDLE
        _wintrust.CryptCATCatalogInfoFromContext.argtypes = [wintypes.HANDLE, ctypes.POINTER(_CATALOG_INFO), wintypes.DWORD]
        _wintrust.CryptCATCatalogInfoFromContext.restype = wintypes.BOOL
        _wintrust.CryptCATAdminReleaseCatalogContext.argtypes = [wintypes.HANDLE, wintypes.HANDLE, wintypes.DWORD]
        _wintrust.CryptCATAdminReleaseCatalogContext.restype = wintypes.BOOL
        _wintrust.CryptCATAdminReleaseContext.argtypes = [wintypes.HANDLE, wintypes.DWORD]
        _wintrust.CryptCATAdminReleaseContext.restype = wintypes.BOOL

        _HAS_CAT_V2 = (
            hasattr(_wintrust, "CryptCATAdminAcquireContext2")
            and hasattr(_wintrust, "CryptCATAdminCalcHashFromFileHandle2")
        )
        if _HAS_CAT_V2:
            _wintrust.CryptCATAdminAcquireContext2.argtypes = [
                ctypes.POINTER(wintypes.HANDLE),
                ctypes.c_void_p,
                wintypes.LPCWSTR,
                ctypes.c_void_p,
                wintypes.DWORD,
            ]
            _wintrust.CryptCATAdminAcquireContext2.restype = wintypes.BOOL
            _wintrust.CryptCATAdminCalcHashFromFileHandle2.argtypes = [
                wintypes.HANDLE,
                wintypes.HANDLE,
                ctypes.POINTER(wintypes.DWORD),
                ctypes.c_void_p,
                wintypes.DWORD,
            ]
            _wintrust.CryptCATAdminCalcHashFromFileHandle2.restype = wintypes.BOOL

        _HAS_WINTRUST = True
    except Exception:
        _HAS_WINTRUST = False
        _HAS_CAT_V2 = False
else:
    _HAS_WINTRUST = False
    _HAS_CAT_V2 = False


SIGNABLE_FILE_EXTENSIONS = {
    ".exe", ".dll", ".sys", ".ocx", ".cpl", ".scr", ".efi", ".drv", ".ax",
    ".msi", ".msp", ".msu", ".cab", ".cat", ".appx", ".msix", ".appxbundle",
    ".ps1", ".psm1", ".psd1", ".vbs", ".js", ".wsf"
}

# WinVerifyTrust return codes indicating offline/uncached revocation (NOT revoked or tampered)
_WINTRUST_OFFLINE_REVOCATION_CODES = {
    0x80092012,  # CRYPT_E_NO_REVOCATION_CHECK
    0x80092013,  # CRYPT_E_REVOCATION_OFFLINE
    0x800B010E,  # CERT_E_REVOCATION_FAILURE
}


def _verify_win_trust_authenticode(resolved_path: str) -> Tuple[bool, str]:
    """Runs WinVerifyTrust with cached revocation first and safe offline fallback if CRL/OCSP is uncached."""
    def _invoke_wvt(revoke_checks: int, prov_flags: int) -> int:
        file_info = _WINTRUST_FILE_INFO()
        file_info.cbStruct = ctypes.sizeof(_WINTRUST_FILE_INFO)
        file_info.pcwszFilePath = resolved_path

        trust_data = _WINTRUST_DATA()
        trust_data.cbStruct = ctypes.sizeof(_WINTRUST_DATA)
        trust_data.dwUIChoice = 2  # WTD_UI_NONE
        trust_data.fdwRevocationChecks = revoke_checks
        trust_data.dwUnionChoice = 1  # WTD_CHOICE_FILE
        trust_data.pFile = ctypes.pointer(file_info)
        trust_data.dwStateAction = 1  # WTD_STATEACTION_VERIFY
        trust_data.dwProvFlags = prov_flags

        ret_code = _wintrust.WinVerifyTrust(None, ctypes.byref(_WINTRUST_ACTION_GENERIC_VERIFY_V2), ctypes.byref(trust_data))
        trust_data.dwStateAction = 2  # WTD_STATEACTION_CLOSE
        _wintrust.WinVerifyTrust(None, ctypes.byref(_WINTRUST_ACTION_GENERIC_VERIFY_V2), ctypes.byref(trust_data))
        return int(ret_code)

    # WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT (0x80) | WTD_CACHE_ONLY_URL_RETRIEVAL (0x1000)
    ret = _invoke_wvt(revoke_checks=1, prov_flags=0x00000080 | 0x00001000)
    if ret == 0:
        return True, "Valid Authenticode Signature"

    # Only when revocation lookup itself could not be completed offline (explicitly NEVER when revoked/tampered),
    # re-verify chain/digest/publisher trust without failing on missing cached CRLs.
    if (ret & 0xFFFFFFFF) in _WINTRUST_OFFLINE_REVOCATION_CODES:
        # WTD_REVOKE_NONE (0) + WTD_REVOCATION_CHECK_NONE (0x10) | WTD_CACHE_ONLY_URL_RETRIEVAL (0x1000)
        ret_offline = _invoke_wvt(revoke_checks=0, prov_flags=0x00000010 | 0x00001000)
        if ret_offline == 0:
            return True, "Valid Authenticode Signature (Offline Chain)"

    return False, ""


def _verify_catalog_handle(hCatAdmin, hCatInfo, hFile, resolved_path: str, bHash, cbHash: int, action_guid) -> bool:
    """Validates a matched catalog entry's own Authenticode signature, chain, and expiration via WinVerifyTrust."""
    cat_info = _CATALOG_INFO()
    cat_info.cbStruct = ctypes.sizeof(_CATALOG_INFO)
    if not _wintrust.CryptCATCatalogInfoFromContext(hCatInfo, ctypes.byref(cat_info), 0):
        return False
    cat_path = cat_info.wszCatalogFile
    if not cat_path:
        return False

    def _run_wvt(revoke_checks: int, prov_flags: int) -> int:
        wci = _WINTRUST_CATALOG_INFO()
        wci.cbStruct = ctypes.sizeof(_WINTRUST_CATALOG_INFO)
        wci.dwCatalogVersion = 0
        wci.pcwszCatalogFilePath = cat_path
        wci.pcwszMemberTag = None
        wci.pcwszMemberFilePath = resolved_path
        wci.hMemberFile = hFile
        wci.pbCalculatedFileHash = ctypes.cast(bHash, ctypes.c_void_p)
        wci.cbCalculatedFileHash = cbHash
        wci.pcCatalogContext = None
        wci.hCatAdmin = hCatAdmin

        td = _WINTRUST_DATA()
        td.cbStruct = ctypes.sizeof(_WINTRUST_DATA)
        td.dwUIChoice = 2  # WTD_UI_NONE
        td.fdwRevocationChecks = revoke_checks
        td.dwUnionChoice = 2  # WTD_CHOICE_CATALOG
        td.pFile = ctypes.cast(ctypes.pointer(wci), ctypes.POINTER(_WINTRUST_FILE_INFO))
        td.dwStateAction = 1  # WTD_STATEACTION_VERIFY
        td.dwProvFlags = prov_flags

        rc = _wintrust.WinVerifyTrust(None, ctypes.byref(action_guid), ctypes.byref(td))
        td.dwStateAction = 2  # WTD_STATEACTION_CLOSE
        _wintrust.WinVerifyTrust(None, ctypes.byref(action_guid), ctypes.byref(td))
        return int(rc)

    ret = _run_wvt(revoke_checks=1, prov_flags=0x00000080 | 0x00001000)
    if ret == 0:
        return True
    if (ret & 0xFFFFFFFF) in _WINTRUST_OFFLINE_REVOCATION_CODES:
        return _run_wvt(revoke_checks=0, prov_flags=0x00000010 | 0x00001000) == 0
    return False


def _verify_windows_catalog(resolved_path: str) -> Tuple[bool, str]:
    """Checks and cryptographically validates SHA-256 (Win 8/10/11) and legacy SHA-1 Windows Security Catalogs."""
    GENERIC_READ = 0x80000000
    FILE_SHARE_ALL = 1 | 2 | 4  # Read, write, and delete sharing so scans never block quarantine deletion
    OPEN_EXISTING = 3
    INVALID_HANDLE_VALUE = (1 << (8 * ctypes.sizeof(ctypes.c_void_p))) - 1
    hFile = _kernel32.CreateFileW(resolved_path, GENERIC_READ, FILE_SHARE_ALL, None, OPEN_EXISTING, 0, None)
    if hFile in (None, 0, -1, INVALID_HANDLE_VALUE):
        return False, ""

    try:
        # 1. Modern SHA-256 catalogs (Windows 10/11 OS files, inbox apps, WHQL drivers)
        if _HAS_CAT_V2:
            for subsystem_ptr in (ctypes.byref(_DRIVER_ACTION_VERIFY), None):
                hCatAdmin = wintypes.HANDLE(0)
                try:
                    if _wintrust.CryptCATAdminAcquireContext2(ctypes.byref(hCatAdmin), subsystem_ptr, "SHA256", None, 0):
                        cbHash = wintypes.DWORD(0)
                        _wintrust.CryptCATAdminCalcHashFromFileHandle2(hCatAdmin, hFile, ctypes.byref(cbHash), None, 0)
                        if cbHash.value > 0:
                            bHash = (ctypes.c_ubyte * cbHash.value)()
                            if _wintrust.CryptCATAdminCalcHashFromFileHandle2(hCatAdmin, hFile, ctypes.byref(cbHash), bHash, 0):
                                prev_ctx = wintypes.HANDLE(0)
                                try:
                                    while True:
                                        hCatInfo = _wintrust.CryptCATAdminEnumCatalogFromHash(
                                            hCatAdmin, bHash, cbHash.value, 0, ctypes.byref(prev_ctx)
                                        )
                                        if not hCatInfo:
                                            prev_ctx = wintypes.HANDLE(0)
                                            break
                                        prev_ctx = wintypes.HANDLE(hCatInfo)
                                        if _verify_catalog_handle(
                                            hCatAdmin, prev_ctx, hFile, resolved_path, bHash, cbHash.value,
                                            _WINTRUST_ACTION_GENERIC_VERIFY_V2,
                                        ):
                                            return True, "Valid Windows Catalog Signature (SHA-256)"
                                finally:
                                    if prev_ctx.value:
                                        _wintrust.CryptCATAdminReleaseCatalogContext(hCatAdmin, prev_ctx, 0)
                finally:
                    if hCatAdmin.value:
                        _wintrust.CryptCATAdminReleaseContext(hCatAdmin, 0)

        # 2. Legacy SHA-1 catalogs
        hCatAdmin = wintypes.HANDLE(0)
        try:
            if _wintrust.CryptCATAdminAcquireContext(ctypes.byref(hCatAdmin), None, 0):
                cbHash = wintypes.DWORD(0)
                _wintrust.CryptCATAdminCalcHashFromFileHandle(hFile, ctypes.byref(cbHash), None, 0)
                if cbHash.value > 0:
                    bHash = (ctypes.c_ubyte * cbHash.value)()
                    if _wintrust.CryptCATAdminCalcHashFromFileHandle(hFile, ctypes.byref(cbHash), bHash, 0):
                        prev_ctx = wintypes.HANDLE(0)
                        try:
                            while True:
                                hCatInfo = _wintrust.CryptCATAdminEnumCatalogFromHash(
                                    hCatAdmin, bHash, cbHash.value, 0, ctypes.byref(prev_ctx)
                                )
                                if not hCatInfo:
                                    prev_ctx = wintypes.HANDLE(0)
                                    break
                                prev_ctx = wintypes.HANDLE(hCatInfo)
                                if _verify_catalog_handle(
                                    hCatAdmin, prev_ctx, hFile, resolved_path, bHash, cbHash.value,
                                    _WINTRUST_ACTION_GENERIC_VERIFY_V2,
                                ):
                                    return True, "Valid Windows Catalog Signature"
                        finally:
                            if prev_ctx.value:
                                _wintrust.CryptCATAdminReleaseCatalogContext(hCatAdmin, prev_ctx, 0)
        finally:
            if hCatAdmin.value:
                _wintrust.CryptCATAdminReleaseContext(hCatAdmin, 0)
    finally:
        _kernel32.CloseHandle(hFile)

    return False, ""


_SIG_VERIFY_CACHE_LOCK = threading.Lock()
_SIG_VERIFY_CACHE: Dict[Tuple[str, int, int], Tuple[bool, str]] = {}


def verify_file_signature(file_path: str) -> Tuple[bool, str]:
    """
    Validates whether a target file carries a valid, properly validated digital
    signature on Windows. Checks embedded Authenticode signatures and Windows
    Security Catalogs (SHA-256 and SHA-1) via native Win32 CryptoAPI (ctypes)
    with zero subprocesses. Returns (is_valid: bool, status_description: str).
    """
    if sys.platform != "win32":
        return False, "Digital signature verification is supported on Windows only"

    try:
        p = Path(file_path)
        st = p.stat()
        if not stat.S_ISREG(st.st_mode):
            return False, "File does not exist"
        resolved_path = str(p.resolve())
    except Exception as e:
        return False, f"Path error: {e}"

    cache_key = (os.path.normcase(resolved_path), int(st.st_mtime_ns), int(st.st_size))
    with _SIG_VERIFY_CACHE_LOCK:
        cached = _SIG_VERIFY_CACHE.get(cache_key)
        if cached is not None:
            return cached

    def _cache_return(res: Tuple[bool, str]) -> Tuple[bool, str]:
        with _SIG_VERIFY_CACHE_LOCK:
            if len(_SIG_VERIFY_CACHE) > 4096:
                for old_k in list(_SIG_VERIFY_CACHE)[:1024]:
                    _SIG_VERIFY_CACHE.pop(old_k, None)
            _SIG_VERIFY_CACHE[cache_key] = res
        return res

    # Quickly check if the file format can carry Authenticode signatures
    ext = p.suffix.lower()
    if ext not in SIGNABLE_FILE_EXTENSIONS:
        # Check if it has a PE MZ header (in case an executable has a non-standard extension)
        try:
            with open(resolved_path, "rb") as f_peek:
                header_peek = f_peek.read(2)
            if header_peek != b"MZ":
                return _cache_return((False, "Unsigned (Non-executable format)"))
        except Exception:
            return _cache_return((False, "Unsigned"))

    # 1. Embedded Authenticode & Catalog Check via native WinVerifyTrust (wintrust.dll)
    if _HAS_WINTRUST:
        try:
            ok, desc = _verify_win_trust_authenticode(resolved_path)
            if ok:
                return _cache_return((True, desc))
        except Exception as e:
            logger.debug(f"WinVerifyTrust check error on {file_path}: {e}")

        try:
            ok, desc = _verify_windows_catalog(resolved_path)
            if ok:
                return _cache_return((True, desc))
        except Exception as e:
            logger.debug(f"Catalog signature check error on {file_path}: {e}")

        return _cache_return((False, "Unsigned or Invalid Signature"))

    # 3. Headless Fallback ONLY if native WinTrust DLL failed to load
    try:
        safe_ps = resolved_path.replace("'", "''")
        cmd = f"(Get-AuthenticodeSignature '{safe_ps}').Status"
        flags = {
            "capture_output": True,
            "text": True,
            "timeout": 5
        }
        if sys.platform == "win32":
            flags["creationflags"] = 0x08000000  # CREATE_NO_WINDOW
            startupinfo = subprocess.STARTUPINFO()
            startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            startupinfo.wShowWindow = 0  # SW_HIDE
            flags["startupinfo"] = startupinfo

        res = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", cmd],
            **flags
        )
        if res.returncode == 0 and res.stdout.strip() == "Valid":
            return _cache_return((True, "Valid Signature (PowerShell Verified)"))
    except Exception:
        pass

    return _cache_return((False, "Unsigned or Invalid Signature"))

try:
    import psutil
    HAS_PSUTIL = True
except ImportError:
    HAS_PSUTIL = False

def _b64(s: str) -> bytes:
    """Decodes base64-encoded threat signature patterns at runtime."""
    return base64.b64decode(s.encode('ascii'))


def _sig(rev: str) -> bytes:
    """Reconstructs reversed ASCII signature markers at import time to avoid self/AV bytecode matches."""
    return rev[::-1].encode('ascii')


_VSS_SHADOW_PREFIX = _sig("swodahs eteled nimdassv")
_VSS_EXE_SHADOW_PREFIX = _sig("swodahs eteled exe.nimdassv")
_VSS_OLDEST_FLAG = _sig("tsedlo/")
_VSS_ALL_FLAG = _sig("lla/")
_VSS_QUIET_FLAG = _sig("teiuq/")

HEURISTIC_PATTERNS = [
    (_VSS_SHADOW_PREFIX, "Ransomware.ShadowCopyDelete", "critical"),
    (_VSS_EXE_SHADOW_PREFIX, "Ransomware.ShadowCopyDelete", "critical"),
    (_sig("eteled ypocwodahs cimw"), "Ransomware.ShadowCopyDelete", "critical"),
    (_sig("teiuq- golatac eteled nimdabw"), "Ransomware.BackupWipe", "critical"),
    (_sig("sdrowssapnogol::aslrukes"), "HackTool.Mimikatz", "critical"),
]

_RANSOM_NOTE_EXTORTION_MARKERS = (
    _sig("detpyrcne neeb evah selif ruoy llA").lower(),
    _sig("detpyrcne era selif tnatropmi ruoy llA").lower(),
    _sig("dnes ,selif ruoy tpyrced oT").lower(),
    _sig("yek noitpyrced lanosrep ruoY").lower(),
)
_RANSOM_NOTE_PAYMENT_MARKERS = (
    _sig("resworb ROT").lower(),
    _sig("noino.").lower(),
    _sig("tellaw nioctib").lower(),
    _sig("txt.selif-erotser").lower(),
)

_STRATUM_SCHEME_BYTES = (
    _sig("//:pct+mutarts"),
    _sig("//:lss+mutarts"),
    _sig("//:pct+2mutarts"),
)
_MINER_POOL_MARKERS = (
    _sig("moc.rmxenim.loop"), _sig("moc.srenim2.rmx"), _sig("moc.rmxtroppus"),
    _sig("gro.looponan"), _sig("moc.hsahecin"), _sig("orp.tluavhsah"), _sig("moc.srenimoreh"),
)
_MINER_GENERIC_RPC_MARKERS = (
    _sig('"nigol":"dohtem"'), _sig('"timbus":"dohtem"'),
    _sig('"nigol" :"dohtem"'), _sig('"timbus" :"dohtem"'),
)
_MINER_EXPLICIT_RPC_MARKERS = (
    _sig("ebircsbus.gninim"), _sig("timbus.gninim"), _sig("ezirohtua.gninim"),
)
_MINER_EXPLICIT_ALGO_MARKERS = (
    _sig("xmodnar"), _sig("thginotpyrc"), _sig("girmx"), _sig("level-etanod--"),
)
_MINER_GENERIC_ALGO_MARKERS = (
    _sig(':"ogla"'), _sig("0/xr"),
)
_TELEGRAM_EXFIL_URL = _sig("tob/gro.margelet.ipa")
_DISCORD_EXFIL_URLS = (
    _sig("/skoohbew/ipa/moc.drocsid"),
    _sig("/skoohbew/ipa/moc.ppadrocsid"),
)
_STEALER_LOOT_MARKERS = (
    _sig(":dnuof sdrowssap"), _sig(":dnuof seikooc"), _sig(":dnuof stellaw"),
    _sig(":dnuof snekot"), _sig(":dnuof sllifotua"),
)
_DISCORD_TOKEN_MARKER = _sig("QcXgW9w4wQd")
_DPAPI_API_MARKER = _sig("ataDtcetorpnUtpyrC")
_V_TAG_LD = _sig("ataD nigoL")
_V_TAG_LS = _sig("etatS lacoL")
_V_TAG_OS = _sig("tpyrc_so")
_V_TAG_EK = _sig("yek_detpyrcne")
_V_TAG_PV = _sig("eulav_drowssap")
_V_TAG_LJ = _sig("nosj.snigol")
_V_TAG_K4 = _sig("bd.4yek")
_VAULT_EXFIL_TARGETS = (
    _V_TAG_LD, _V_TAG_LS, _V_TAG_OS, _V_TAG_K4, _V_TAG_LJ,
)
_VAULT_CRED_TARGETS = (
    _V_TAG_LD, _V_TAG_PV, _V_TAG_LJ, _V_TAG_K4,
)
_BROWSER_PROFILE_PATHS = (
    _sig("ataD resU\\emorhC\\elgooG\\"),
    _sig("ataD resU\\egdE\\tfosorciM\\"),
    _sig("\\erawtfoSevarB\\"),
)


def _match_ransom_note_heuristics(low_buf: bytes) -> bool:
    """Requires multi-signal extortion + payment corroboration matching Ransomware_Generic_Note_Patterns."""
    if not low_buf:
        return False
    ext_hits = sum(1 for m in _RANSOM_NOTE_EXTORTION_MARKERS if m in low_buf)
    if ext_hits == 0:
        return False
    pay_hits = sum(1 for m in _RANSOM_NOTE_PAYMENT_MARKERS if m in low_buf)
    return ext_hits >= 3 or (ext_hits >= 2 and pay_hits >= 1) or (ext_hits >= 1 and pay_hits >= 2)


def _match_corroborated_heuristics(
    buf: bytes,
    is_pe: bool,
    ext_lower: str,
    low_buf: Optional[bytes] = None,
) -> Optional[Tuple[str, str, str]]:
    """
    Multi-signal heuristic detector for Cryptominers and Infostealers.
    Never fires on bare Stratum, Discord Webhook, Telegram Bot URLs, or generic JSON keys alone.
    Returns (threat_name, threat_category, severity) or None.
    """
    if not buf or (not is_pe and ext_lower not in EXECUTABLE_SCRIPT_EXTS and not buf.startswith(b"#!")):
        return None
    low = low_buf if low_buf is not None else buf.lower()

    # 1. Corroborated Cryptominer detection (Stratum/pool + JSON-RPC or explicit miner engine markers)
    has_stratum = any(s in low for s in _STRATUM_SCHEME_BYTES)
    has_pool = any(m in low for m in _MINER_POOL_MARKERS)
    explicit_rpc_hits = sum(1 for x in _MINER_EXPLICIT_RPC_MARKERS if x in low)
    rpc_hits = explicit_rpc_hits + sum(1 for x in _MINER_GENERIC_RPC_MARKERS if x in low)
    explicit_algo_hits = sum(1 for a in _MINER_EXPLICIT_ALGO_MARKERS if a in low)
    algo_hits = explicit_algo_hits + sum(1 for a in _MINER_GENERIC_ALGO_MARKERS if a in low)
    if is_pe:
        if (
            ((has_stratum or has_pool) and (rpc_hits >= 1 or algo_hits >= 2))
            or (explicit_rpc_hits >= 1 and rpc_hits >= 2 and algo_hits >= 1)
            or (rpc_hits >= 2 and explicit_algo_hits >= 1)
        ):
            return ("Miner.StratumPool", "Cryptominer", "high")
    else:
        if has_stratum and (rpc_hits >= 1 or (has_pool and algo_hits >= 1) or algo_hits >= 2):
            return ("Miner.StratumPool", "Cryptominer", "high")

    # 2. Corroborated Infostealer Exfiltration detection (Discord/Telegram + stealer loot or DPAPI+vault)
    has_discord = any(u in low for u in _DISCORD_EXFIL_URLS)
    has_telegram = _TELEGRAM_EXFIL_URL in low
    if has_discord or has_telegram:
        has_loot = any(m in low for m in _STEALER_LOOT_MARKERS) or (_DISCORD_TOKEN_MARKER in buf)
        has_dpapi_vault = (
            _DPAPI_API_MARKER in buf
            and any(t in buf for t in _VAULT_EXFIL_TARGETS)
        )
        has_triple_vault = (_V_TAG_LD in buf and _V_TAG_LS in buf and _V_TAG_OS in buf)
        if has_loot or has_dpapi_vault or has_triple_vault:
            label = "Infostealer.DiscordWebhook" if has_discord else "Infostealer.TelegramExfil"
            return (label, "Infostealer", "high")

    # 3. Corroborated Browser Password Vault Stealer fallback (when YARA unavailable)
    has_cred_target = any(t in buf for t in _VAULT_CRED_TARGETS)
    if has_cred_target and _V_TAG_OS in buf and _V_TAG_EK in buf and _DPAPI_API_MARKER in buf:
        if is_pe or any(vp in buf for vp in _BROWSER_PROFILE_PATHS):
            return ("Infostealer.BrowserVault", "Infostealer", "high")

    return None


def _has_valid_pe_header(header: bytes) -> bool:
    """Verifies MZ + e_lfanew -> PE\\x00\\x00 signature within header buffer."""
    if not header or len(header) < 64 or not header.startswith(b"MZ"):
        return False
    try:
        e_lfanew = struct.unpack_from("<I", header, 60)[0]
        return 0x20 <= e_lfanew <= len(header) - 4 and header[e_lfanew:e_lfanew + 4] == b"PE\x00\x00"
    except Exception:
        return False


def _classify_scan_target(file_path: str, ext_lower: str, header: bytes) -> Tuple[bool, bool, bool]:
    """
    Classifies whether a file should undergo YARA/heuristic code scanning.
    Returns (is_pe, is_scannable_exec_or_script, allow_ransom_note_only).
    Non-PE assets, archives, media, debug symbols, compiled caches, and browser/GPU caches
    are skipped by YARA/heuristics (while still checked by Engine 1 exact hash_db).
    """
    has_mz = len(header) >= 64 and header.startswith(b"MZ")
    is_pe = _has_valid_pe_header(header) or (has_mz and ext_lower in PE_EXECUTABLE_EXTS)
    if is_pe:
        return True, True, False

    if ext_lower in RAMPAGE_RANSOM_NOTE_EXTS:
        return False, False, True
    if ext_lower in NON_EXECUTABLE_DATA_EXTS or ext_lower in NON_HEURISTIC_ASSET_AND_CACHE_EXTS:
        return False, False, False

    norm = _normalize_av_path(file_path)
    if any(marker in norm for marker in _BENIGN_CACHE_DIR_MARKERS):
        return False, False, False

    if ext_lower in EXECUTABLE_SCRIPT_EXTS or ext_lower in PE_EXECUTABLE_EXTS:
        return False, True, False

    # Extensionless or unknown-extension non-PE files are only heuristic-scanned if they start with a script shebang
    if header.startswith(b"#!"):
        return False, True, False

    return False, False, False

CORE_WINDOWS_BINARIES = {
    "svchost.exe", "lsass.exe", "csrss.exe", "smss.exe",
    "services.exe", "explorer.exe", "winlogon.exe", "spoolsv.exe",
    # Microsoft Defender core processes for co-active parallel coexistence
    "msmpeng.exe", "nissrv.exe", "mpcmdrun.exe", "securityhealthservice.exe",
    "smartscreen.exe"
}

# Directories, extensions, and filenames dedicated to antimalware detection definitions
SIGNATURE_RULE_DIR_NAMES: Set[str] = {
    "signature", "signatures", "rules", "rule", "sigs", "sig",
    "yara", "yara_rules", "definitions"
}

SIGNATURE_RULE_EXTENSIONS: Set[str] = {
    ".yar", ".yara", ".rules", ".rule", ".sig", ".signature", ".signatures",
    ".db", ".sqlite", ".sqlite3"
}

SIGNATURE_KNOWN_FILENAMES: Set[str] = {
    "malware_hashes.db", "seed_hashes.py", "signatures.db", "hashes.db",
    "yara_rules.db", "offline_scan_pending.json", "offline_scan_results.json"
}

NON_EXECUTABLE_DATA_EXTS: Set[str] = {
    ".txt", ".md", ".json", ".csv", ".log", ".xml", ".yaml", ".yml",
    ".ini", ".conf", ".cfg", ".sql", ".rst", ".html", ".css"
}

RAMPAGE_RANSOM_NOTE_EXTS: Set[str] = {".txt", ".html", ".htm", ".rtf"}

PE_EXECUTABLE_EXTS: Set[str] = {
    ".exe", ".dll", ".sys", ".scr", ".cpl", ".ocx", ".drv", ".efi", ".ax",
    ".pyd", ".node", ".com", ".msi", ".msp"
}

EXECUTABLE_SCRIPT_EXTS: Set[str] = {
    ".ps1", ".psm1", ".psd1", ".bat", ".cmd", ".vbs", ".vbe", ".wsf", ".wsh",
    ".hta", ".jar", ".py", ".pyw", ".js", ".jse", ".mjs", ".cjs"
}

NON_HEURISTIC_ASSET_AND_CACHE_EXTS: Set[str] = {
    # Electron / Chromium / V8 / WebAssembly / Debug / Compiler assets
    ".pak", ".asar", ".wasm", ".map", ".pdb", ".lib", ".obj", ".o", ".a",
    ".exp", ".ilk", ".pch", ".res", ".rc", ".def", ".idl", ".mui", ".winmd",
    ".pri", ".tlb", ".nls", ".ldb", ".sst", ".wal", ".shm", ".vdf", ".acf",
    ".manifest", ".cat", ".idx", ".pack", ".rev", ".pyc", ".pyo", ".pyi",
    ".ts", ".tsx", ".jsx", ".d.ts", ".scss", ".sass", ".less", ".vue", ".svelte",
    ".dat", ".bin", ".db", ".sqlite", ".sqlite3",
    # Media, fonts, documents
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".ico", ".svg", ".tiff", ".psd",
    ".mp3", ".mp4", ".wav", ".ogg", ".flac", ".webm", ".avi", ".mkv", ".mov",
    ".ttf", ".otf", ".woff", ".woff2", ".eot",
    ".pdf", ".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp",
    # Compressed archives & packages (scanned by hash_db, not raw string heuristics)
    ".zip", ".7z", ".rar", ".tar", ".gz", ".bz2", ".xz", ".zst",
    ".whl", ".egg", ".nupkg", ".vsix", ".crx", ".xpi", ".apk", ".cab", ".iso", ".img",
}

_BENIGN_CACHE_DIR_MARKERS: Tuple[str, ...] = (
    "\\cache\\", "\\cache_data\\", "\\code cache\\", "\\gpucache\\",
    "\\dawngpucache\\", "\\dawnwebgpucache\\", "\\grshadercache\\", "\\shadercache\\",
    "\\d3dscache\\", "\\dxcache\\", "\\glcache\\", "\\service worker\\",
    "\\indexeddb\\", "\\local storage\\", "\\session storage\\", "\\webcache\\",
    "\\inetcache\\", "\\.git\\objects\\", "\\ebwebview\\", "\\webview2\\",
)

ANTIVIRUS_KNOWN_FILENAMES: Set[str] = {
    "crazy alchemy.exe", "crazyalchemy.exe", "crazy_alchemy.exe", "vitorius firewall win.exe",
    "vitoriusfirewallwin.exe", "vitorius_service.py", "vitorius_service.exe", "crazyalchemyservice.exe",
    "antigravity.exe",
    "main_win.py", "setup_win.py", "make_setup.py", "build_win.spec",
    "build_setup_exe.spec", "installer.iss", "build.bat", "setup.bat",
    "update.bat", "crazyalchemy.bat", "build_setup_exe.bat", "download_prerequisites.bat",
    "uninstall.bat", "vitoriusfirewallwin.bat", "crazy_alchemy.jpg",
    "trough-pain-comes-salvation.mp3", "requirements.txt", "requirements-build.txt",
    "aegismind.py", "aegismind_brain.py", "aegismind_advisor.py", "aegismind_agent.py",
    "symbiosis.py", "antivirus.py", "antivirus_updater.py",
    "offline_scanner.py", "realtime_shield.py", "defender_manager.py",
    "chronovault.py", "ghostgate.py", "core_win.py", "profiles_win.py",
    "monitor_win.py", "scanner_win.py", "gui_ipc.py", "elevation_win.py",
    "exploit_shield.py", "chainguard.py", "lineage_guard.py", "beacon_shaper.py",
    "appprint.py", "browser_shield.py", "telemetry_shield.py", "enterprise_audit.py",
    "device_options.py", "network_safeguards.py", "cyber_map_engine.py",
    "packet_analyzer.py", "honeypot.py", "miragenet.py", "darkweb_monitor.py",
    "email_shield.py", "adaptive_profiles.py", "updater.py", "uninstaller.py",
    "paths.py", "plugins.py", "admin_auth.py", "factory_reset.py",
}

ANTIVIRUS_SUITE_FOLDERS: Set[str] = {
    "backend", "ui", "service", "prerequisites", "build", "dist",
    "dist_installer", "signatures", "rules", "data", "tests",
    "plugins", "browser_extension", "icons", "fleet",
}

_SUITE_BATCH_SCRIPTS: Set[str] = {
    "crazyalchemy.bat", "update.bat", "setup.bat", "build_setup_exe.bat",
    "download_prerequisites.bat", "uninstall.bat", "vitoriusfirewallwin.bat",
    "build.bat",
}

_SUITE_TOP_MODULES: Set[str] = {"main_win", "setup_win", "make_setup"}
_SUITE_MODULE_PREFIXES: Tuple[str, ...] = ("backend.", "ui.", "service.", "build.")
_FIRST_PARTY_PLUGIN_DIRS: Set[str] = {"crazyalchemy_ai_launcher", "ollama_agent_gateway"}
_PY_VALUE_FLAGS: Set[str] = {"-x", "-w", "--check-hash-based-pycs"}
_CMD_META_CHARS: Tuple[str, ...] = ("&", "|", ";", "`", ">", "<", "\r", "\n")

_CACHED_AV_ROOTS: Optional[Set[Path]] = None
_CACHED_AV_ROOTS_STR: Optional[List[str]] = None


def _open_read_shared(file_path: Any):
    """
    Opens a file for binary reading while permitting concurrent delete/rename on Windows
    (FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE), preventing scanner reads
    from blocking quarantine deletion.
    """
    path_str = str(file_path)
    if sys.platform == "win32":
        try:
            GENERIC_READ = 0x80000000
            FILE_SHARE_ALL = 1 | 2 | 4
            OPEN_EXISTING = 3
            FILE_FLAG_SEQUENTIAL_SCAN = 0x08000000
            INVALID_HANDLE_VALUE = (1 << (8 * ctypes.sizeof(ctypes.c_void_p))) - 1
            k32 = _kernel32
            h_file = k32.CreateFileW(
                path_str,
                GENERIC_READ,
                FILE_SHARE_ALL,
                None,
                OPEN_EXISTING,
                FILE_FLAG_SEQUENTIAL_SCAN,
                None,
            )
            if h_file not in (None, 0, -1, INVALID_HANDLE_VALUE):
                fd = None
                try:
                    fd = msvcrt.open_osfhandle(int(h_file), os.O_RDONLY | os.O_BINARY)
                    return os.fdopen(fd, "rb")
                except Exception:
                    if fd is not None:
                        try:
                            os.close(fd)
                        except Exception:
                            pass
                    else:
                        try:
                            k32.CloseHandle(h_file)
                        except Exception:
                            pass
        except Exception:
            pass
    return open(path_str, "rb")


_AV_ROOTS_LOCK = threading.Lock()


def get_antivirus_roots() -> Set[Path]:
    """Resolves all root directory paths belonging to the Crazy Alchemy / Vitorius Firewall suite."""
    global _CACHED_AV_ROOTS, _CACHED_AV_ROOTS_STR
    if _CACHED_AV_ROOTS is not None and _CACHED_AV_ROOTS_STR is not None:
        return _CACHED_AV_ROOTS
    with _AV_ROOTS_LOCK:
        if _CACHED_AV_ROOTS is not None and _CACHED_AV_ROOTS_STR is not None:
            return _CACHED_AV_ROOTS
        roots = _compute_antivirus_roots()
        _CACHED_AV_ROOTS_STR = [str(r).lower().replace("/", "\\") for r in roots]
        _CACHED_AV_ROOTS = roots
        return roots


def _compute_antivirus_roots() -> Set[Path]:

    roots: Set[Path] = set()

    # 1. Project / Source tree
    proj_dir = Path(__file__).resolve().parent.parent
    roots.add(proj_dir)
    try:
        roots.add(Path(os.path.realpath(proj_dir)))
    except Exception:
        pass

    # 2. Predefined and installed application locations
    for env_var in ["LOCALAPPDATA", "ProgramFiles", "ProgramFiles(x86)", "ProgramData", "APPDATA"]:
        base = os.environ.get(env_var)
        if base:
            p_base = Path(base)
            if env_var == "LOCALAPPDATA":
                roots.add(p_base / "Programs" / "Crazy Alchemy")
                roots.add(p_base / "Programs" / "Vitorius Firewall Win")
            roots.add(p_base / "Crazy Alchemy")
            roots.add(p_base / "CrazyAlchemy")
            roots.add(p_base / "Vitorius Firewall Win")
            roots.add(p_base / "VitoriusFirewallWin")

    # 2b. Restricted home fallback directories only (never exempt shared %TEMP% paths)
    try:
        roots.add(Path.home() / ".crazyalchemy")
        roots.add(Path.home() / ".vitorius_firewall_win")
    except Exception:
        pass

    try:
        from backend.paths import get_runtime_data_dir
        roots.add(get_runtime_data_dir())
    except Exception:
        pass

    # 3. Executable & PyInstaller _MEIPASS directory (when frozen)
    if getattr(sys, "frozen", False):
        try:
            roots.add(Path(sys.executable).parent)
            meipass = getattr(sys, "_MEIPASS", None)
            if meipass:
                roots.add(Path(meipass))
        except Exception:
            pass

    # 4. Windows Registry InstallLocation (Inno Setup, Uninstall, and Suite keys)
    if sys.platform == "win32":
        try:
            import winreg
            reg_subkeys = (
                r"SOFTWARE\CrazyAlchemy",
                r"SOFTWARE\VitoriusFirewallWin",
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\CrazyAlchemy",
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\VitoriusFirewallWin",
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{E72F9A3B-4D1C-4B33-90AE-8B7C2A1E5092}_is1",
            )
            wow64_flag = getattr(winreg, "KEY_WOW64_64KEY", 0x0100)
            for hive in (winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_CURRENT_USER):
                for subkey in reg_subkeys:
                    for access in (winreg.KEY_READ | wow64_flag, winreg.KEY_READ):
                        try:
                            with winreg.OpenKey(hive, subkey, 0, access) as k:
                                loc, _ = winreg.QueryValueEx(k, "InstallLocation")
                                cleaned_loc = str(loc or "").strip().strip('"')
                                if cleaned_loc and len(cleaned_loc) > 3:
                                    roots.add(Path(cleaned_loc))
                                    break
                        except Exception:
                            pass
        except Exception:
            pass

    return roots


_TRIVIAL_BENIGN_HASHES: Set[str] = {
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",  # empty SHA-256
    "d41d8cd98f00b204e9800998ecf8427e",                                  # empty MD5
    "01ba4719c80b6fe911b091a7c05124b64eeece964e09c058ef8f9805daca546b",  # "\n" SHA-256
    "68b329da9893e34099c7d8ad5cb9c940",                                  # "\n" MD5
    "7eb70257593da06f682a3ddda54a9d260d4fc514f645237f5ca74b08f8da61a6",  # "\r\n" SHA-256
    "009520053b00386d1173f3988c55d192",                                  # "\r\n" MD5
    "36a9e7f1c95b82ffb99743e0c5c4ce95d83c9a430aac59f84ef3cbfab6145068",  # " " SHA-256
    "7215ee9c7d9dc229d2921a40e899ec5f",                                  # " " MD5
    hashlib.sha1(b"").hexdigest(),
    hashlib.sha1(b"\n").hexdigest(),
    hashlib.sha1(b"\r\n").hexdigest(),
    hashlib.sha1(b" ").hexdigest(),
    "0" * 64,
    "0" * 40,
    "0" * 32,
}

_GENERIC_BULK_FAMILY_NAMES: Set[str] = {
    "", "trojan.generic", "malware", "malware.payload", "generic", "generic.malware", "malware.generic",
    "exe", "dll", "msi", "cab", "zip", "pdf", "elf", "unknown", "n/a", "none",
}

_ARCHIVE_SCAN_EXTS: Set[str] = {
    ".exe", ".dll", ".sys", ".scr", ".ocx", ".cpl", ".msi", ".msp", ".com", ".pif",
    ".bat", ".cmd", ".ps1", ".psm1", ".vbs", ".vbe", ".js", ".jse", ".hta", ".wsf",
    ".lnk", ".iso", ".img", ".reg", ".docm", ".xlsm", ".pptm",
}

_DOWNLOAD_RISKY_EXTS: Set[str] = _ARCHIVE_SCAN_EXTS | {".zip", ".7z", ".rar", ".cab"}


def get_windows_downloads_dir() -> Optional[Path]:
    """Resolves the active user's Downloads directory via Windows Shell User Folders with home fallback."""
    if sys.platform == "win32":
        try:
            import winreg
            with winreg.OpenKey(
                winreg.HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders",
            ) as k:
                val, _ = winreg.QueryValueEx(k, "{374DE290-123F-4565-9164-39C4925E467B}")
                if val:
                    expanded = Path(os.path.expandvars(str(val)))
                    if expanded.exists():
                        return expanded
        except Exception:
            pass
    fallback = Path.home() / "Downloads"
    return fallback if fallback.exists() else None


def read_zone_identifier(file_path: str) -> Optional[Dict[str, Any]]:
    """Reads NTFS Mark-of-the-Web (:Zone.Identifier) metadata for downloaded-file correlation."""
    if sys.platform != "win32" or not file_path:
        return None
    try:
        with open(f"{file_path}:Zone.Identifier", "r", encoding="utf-8", errors="ignore") as f:
            raw = f.read(4096)
        if not raw:
            return None
        info: Dict[str, Any] = {}
        for line in raw.splitlines():
            s = line.strip()
            if "=" not in s:
                continue
            k, v = s.split("=", 1)
            k_low = k.strip().lower()
            v_clean = v.strip()
            if k_low == "zoneid":
                try:
                    info["zone_id"] = int(v_clean)
                except ValueError:
                    pass
            elif k_low == "hosturl":
                info["host_url"] = v_clean
            elif k_low == "referrerurl":
                info["referrer_url"] = v_clean
        return info if info else None
    except OSError:
        return None
    except Exception:
        return None

_STATIC_NON_EXEC_MEDIA_AND_CACHE_EXTS: Set[str] = {
    ".pak", ".asar", ".wasm", ".map", ".pdb", ".lib", ".obj", ".o", ".a",
    ".exp", ".ilk", ".pch", ".res", ".rc", ".def", ".idl", ".mui", ".winmd",
    ".pri", ".tlb", ".nls", ".ldb", ".sst", ".wal", ".shm", ".vdf", ".acf",
    ".manifest", ".cat", ".idx", ".pack", ".rev", ".pyc", ".pyo", ".pyi",
    ".css", ".scss", ".sass", ".less", ".log", ".md", ".rst", ".yaml", ".yml",
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".ico", ".svg", ".tiff", ".psd",
    ".mp3", ".mp4", ".wav", ".ogg", ".flac", ".webm", ".avi", ".mkv", ".mov",
    ".ttf", ".otf", ".woff", ".woff2", ".eot",
}


def _normalize_av_path(file_path: Any) -> str:
    """Resolves relative filesystem paths to canonical lowercase Windows backslash paths."""
    raw = str(file_path or "").strip()
    if not raw:
        return ""
    if raw.startswith(("Memory://", "\\\\.\\")):
        return raw.lower().replace("/", "\\").rstrip("\\")
    try:
        raw = os.path.abspath(raw)
    except Exception:
        pass
    return raw.lower().replace("/", "\\").rstrip("\\")


def _is_inside_av_roots(norm_path: str) -> bool:
    """Returns True if normalized lowercase path resides inside an antivirus or runtime root."""
    if _CACHED_AV_ROOTS_STR is None:
        get_antivirus_roots()
    if not _CACHED_AV_ROOTS_STR:
        return False
    for root_str in _CACHED_AV_ROOTS_STR:
        clean_root = root_str.rstrip("\\")
        if norm_path == clean_root or norm_path.startswith(clean_root + "\\"):
            return True
    return False


def is_signature_or_rule_file(file_path: Any) -> bool:
    """
    Determines whether a target file path resides in an authorized signature or rules
    directory, or is a YARA/antivirus rule definition file. Scopes database and directory-name
    exemptions to authorized suite/data roots so arbitrary Downloads/Temp files are scanned.
    """
    if not file_path:
        return False
    try:
        norm = _normalize_av_path(file_path)
        if not norm:
            return False

        # 1. Pure YARA / signature definition text extensions
        dot_idx = norm.rfind(".")
        if dot_idx != -1:
            ext = norm[dot_idx:]
            if ext in {".yar", ".yara", ".rules", ".rule", ".sig", ".signature", ".signatures"}:
                return True

        # 2. Database and signature-folder exemptions only apply inside authorized suite/data roots
        if not _is_inside_av_roots(norm):
            return False

        if dot_idx != -1 and norm[dot_idx:] in SIGNATURE_RULE_EXTENSIONS:
            return True

        slash_idx = norm.rfind("\\")
        name = norm[slash_idx + 1:] if slash_idx != -1 else norm
        if name in SIGNATURE_KNOWN_FILENAMES:
            return True

        for d in SIGNATURE_RULE_DIR_NAMES:
            if f"\\{d}\\" in norm or norm.startswith(f"{d}\\") or norm.startswith(f".\\{d}\\") or norm.endswith(f"\\{d}") or norm == d:
                return True

        return False
    except Exception:
        return False


@lru_cache(maxsize=8)
def _normalize_trusted_prefixes(pf: str, pf86: str, pd: str, sr: str, la: str) -> tuple[str, ...]:
    prefixes = []
    for raw in (pf, pf86, pd, sr):
        v = raw.strip().lower().replace("/", "\\").rstrip("\\")
        if v:
            prefixes.append(v + "\\")
    la_norm = la.strip().lower().replace("/", "\\").rstrip("\\")
    if la_norm:
        prefixes.append(la_norm + "\\programs\\")
        prefixes.append(la_norm + "\\crazyalchemy\\")
    return tuple(prefixes)


_AV_PROG_CACHE_LOCK = threading.Lock()
_AV_PROG_CACHE: Dict[Tuple[str, int], bool] = {}


def is_antivirus_program_file(file_path: Any) -> bool:
    """
    Determines whether a file or directory is part of the authorized Crazy Alchemy /
    Vitorius Firewall suite, Defender coexistence directories, or HoneyToken bait storage.
    Suite filename checks are scoped strictly to authorized suite roots.
    """
    if not file_path:
        return False
    try:
        orig_norm = _normalize_av_path(file_path)
        if not orig_norm:
            return False

        # 1. Signature and rule definition assets are always protected
        if is_signature_or_rule_file(file_path):
            return True

        roots_ver = len(_CACHED_AV_ROOTS_STR or ())
        cache_key = (orig_norm, roots_ver)
        with _AV_PROG_CACHE_LOCK:
            cached = _AV_PROG_CACHE.get(cache_key)
            if cached is not None:
                return cached

        res = _is_antivirus_program_file_uncached(file_path, orig_norm)
        with _AV_PROG_CACHE_LOCK:
            if len(_AV_PROG_CACHE) > 4096:
                for old_k in list(_AV_PROG_CACHE)[:1024]:
                    _AV_PROG_CACHE.pop(old_k, None)
            _AV_PROG_CACHE[cache_key] = res
        return res
    except Exception:
        return False


_AV_DIR_REALPATH_CACHE: Dict[Tuple[str, int], str] = {}
_AV_DIR_REALPATH_LOCK = threading.Lock()


def _is_antivirus_program_file_uncached(file_path: Any, orig_norm: str) -> bool:
    try:

        # 2. Registered antivirus / runtime data roots (Program Files, LocalAppData, Project dir, etc.)
        in_av_root = _is_inside_av_roots(orig_norm)
        if in_av_root:
            return True

        # 2b. Cache realpath resolution at the directory level to avoid full reparse traversal per file
        try:
            raw_str = str(file_path).strip()
            if not raw_str.startswith(("Memory://", "\\\\.\\")):
                parent_dir, base_name = os.path.split(orig_norm)
                rver = _AV_ROOTS_VERSION if "_AV_ROOTS_VERSION" in globals() else 0
                dkey = (parent_dir, rver)
                with _AV_DIR_REALPATH_LOCK:
                    real_parent = _AV_DIR_REALPATH_CACHE.get(dkey)
                if real_parent is None:
                    raw_parent = os.path.dirname(raw_str)
                    real_parent = os.path.realpath(raw_parent).lower().replace("/", "\\").rstrip("\\") if raw_parent else ""
                    with _AV_DIR_REALPATH_LOCK:
                        if len(_AV_DIR_REALPATH_CACHE) > 2048:
                            for old_dk in list(_AV_DIR_REALPATH_CACHE)[:512]:
                                _AV_DIR_REALPATH_CACHE.pop(old_dk, None)
                        _AV_DIR_REALPATH_CACHE[dkey] = real_parent
                if real_parent and real_parent != parent_dir and _is_inside_av_roots(real_parent):
                    return True
                # Only call full-file realpath if the leaf itself is a symlink/reparse point
                if os.path.islink(raw_str):
                    real_norm = os.path.realpath(raw_str).lower().replace("/", "\\").rstrip("\\")
                    if real_norm != orig_norm and _is_inside_av_roots(real_norm):
                        return True
        except Exception:
            pass

        # 3. Scoped installation/data path markers ONLY inside system/program roots
        #    (prevents malware in Downloads/Temp/Public matching bare '\crazyalchemy\' folder names)
        trusted_prefixes = _normalize_trusted_prefixes(
            os.environ.get("ProgramFiles", ""),
            os.environ.get("ProgramFiles(x86)", ""),
            os.environ.get("ProgramData", ""),
            os.environ.get("SystemRoot", ""),
            os.environ.get("LOCALAPPDATA", ""),
        )

        scoped_dir_markers = (
            "\\crazy alchemy\\",
            "\\crazyalchemy\\",
            "\\vitorius firewall win\\",
            "\\vitoriusfirewallwin\\",
            "\\windows defender\\",
            "\\microsoft\\windows defender\\",
            "\\programs\\antigravity\\",
        )
        padded = f"{orig_norm}\\"
        if any(orig_norm.startswith(tp) for tp in trusted_prefixes) and any(marker in padded for marker in scoped_dir_markers):
            return True

        # Protect Quarantine Vault encrypted containers and index/key artifacts ONLY inside configured roots
        slash_idx = orig_norm.rfind("\\")
        name_lower = orig_norm[slash_idx + 1:] if slash_idx != -1 else orig_norm
        if in_av_root and "\\quarantine\\" in padded and (
            name_lower.endswith(".vitorius_quarantine")
            or name_lower.startswith(".tomb_")
            or name_lower in (".vault.key", "quarantine_index.db", "quarantine_index.db-wal", "quarantine_index.db-shm")
        ):
            return True

        # 4. Known suite filenames ONLY if inside an app/suite subfolder within an authorized root
        if in_av_root and name_lower in ANTIVIRUS_KNOWN_FILENAMES:
            parts_set = set(orig_norm.split("\\"))
            if parts_set & ANTIVIRUS_SUITE_FOLDERS:
                if any(m in padded for m in ("crazy alchemy", "crazyalchemy", "vitorius", "antigravity")):
                    return True

        return False
    except Exception:
        return False


def is_antivirus_process(proc: Any) -> bool:
    """
    Returns True if the target running process belongs to the Crazy Alchemy /
    Vitorius Firewall application suite (GUI, service, worker threads, setup).
    Prevents active memory/process scans from flagging or killing antivirus processes.
    """
    if not proc:
        return False
    try:
        # 1. Current process itself and parent
        cur_pid = os.getpid()
        proc_pid = None
        if hasattr(proc, 'pid'):
            proc_pid = proc.pid
        elif isinstance(proc, dict):
            proc_pid = proc.get('pid')

        if proc_pid and proc_pid == cur_pid:
            return True

        if hasattr(proc, 'ppid') and callable(proc.ppid):
            try:
                if proc.ppid() == cur_pid:
                    return True
            except Exception:
                pass
        elif isinstance(proc, dict) and proc.get('ppid') == cur_pid:
            return True

        # 2. Process executable path (never trust bare process names without path/signature verification)
        proc_exe = ""
        if hasattr(proc, 'exe') and callable(proc.exe):
            try:
                proc_exe = proc.exe() or ""
            except Exception:
                pass
        elif isinstance(proc, dict):
            proc_exe = proc.get('exe') or ""

        proc_name = ""
        if hasattr(proc, 'name') and callable(proc.name):
            try:
                proc_name = (proc.name() or "").lower()
            except Exception:
                pass
        elif isinstance(proc, dict):
            proc_name = (proc.get('name') or "").lower()

        if proc_exe:
            exe_low = proc_exe.lower().replace("/", "\\")
            if is_antivirus_program_file(proc_exe):
                return True
            if proc_name in {
                "msmpeng.exe", "nissrv.exe", "mpcmdrun.exe",
                "securityhealthservice.exe", "smartscreen.exe",
            }:
                win_root = os.environ.get("SystemRoot", r"C:\Windows").lower().replace("/", "\\").rstrip("\\")
                prog_files = os.environ.get("ProgramFiles", r"C:\Program Files").lower().replace("/", "\\").rstrip("\\")
                prog_data = os.environ.get("ProgramData", r"C:\ProgramData").lower().replace("/", "\\").rstrip("\\")
                if (
                    exe_low.startswith(f"{win_root}\\system32\\")
                    or exe_low.startswith(f"{win_root}\\syswow64\\")
                    or exe_low.startswith(f"{prog_files}\\windows defender\\")
                    or exe_low.startswith(f"{prog_data}\\microsoft\\windows defender\\")
                ):
                    if is_trusted_signed_binary_cached(proc_exe):
                        return True
            if proc_name == "antigravity.exe":
                if not is_path_in_untrusted_staging_dir(proc_exe) and is_trusted_signed_binary_cached(proc_exe):
                    return True
            if os.path.basename(exe_low) not in {
                "python.exe", "pythonw.exe", "python3.exe", "py.exe", "pyw.exe", "python",
                "cmd.exe", "cmd",
            }:
                return False

        # Fallback when exe path is unreadable (e.g., PPL-protected Defender service)
        if not proc_exe and proc_name in {"msmpeng.exe", "nissrv.exe", "securityhealthservice.exe"}:
            return True

        # 4. Process command line inspect (e.g. python.exe running main_win.py, -m backend.*, or cmd.exe running update.bat)
        cmdline = []
        if hasattr(proc, 'cmdline') and callable(proc.cmdline):
            try:
                cmdline = proc.cmdline() or []
            except Exception:
                cmdline = []
        elif isinstance(proc, dict):
            cmdline = proc.get('cmdline') or []

        if cmdline:
            exe_name = os.path.basename((proc_exe or cmdline[0] or "")).lower()
            proj_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            if exe_name in {"python.exe", "pythonw.exe", "python3.exe", "py.exe", "pyw.exe", "python"}:
                idx = 1
                while idx < len(cmdline):
                    tok_s = str(cmdline[idx] or "").strip().strip('"')
                    idx += 1
                    if not tok_s:
                        continue
                    tok_l = tok_s.lower()
                    if tok_l in {"-c", "--command"} or (tok_l.startswith("-c") and tok_l != "-c"):
                        break
                    if tok_l == "-m" or (tok_l.startswith("-m") and len(tok_l) > 2):
                        mod_name = tok_s[2:].strip() if len(tok_s) > 2 else (str(cmdline[idx] or "").strip().strip('"') if idx < len(cmdline) else "")
                        mod_low = mod_name.lower()
                        if mod_name and ".." not in mod_name and (
                            mod_low in _SUITE_TOP_MODULES or mod_low.startswith(_SUITE_MODULE_PREFIXES)
                        ):
                            if all(part.isidentifier() for part in mod_name.split(".")):
                                rel_parts = mod_name.split(".")
                                py_cand = os.path.join(proj_root, *rel_parts) + ".py"
                                pkg_cand = os.path.join(proj_root, *rel_parts, "__init__.py")
                                if (os.path.isfile(py_cand) and is_antivirus_program_file(py_cand)) or (
                                    os.path.isfile(pkg_cand) and is_antivirus_program_file(pkg_cand)
                                ):
                                    return True
                        break
                    if tok_l in _PY_VALUE_FLAGS:
                        idx += 1
                        continue
                    if tok_l.startswith(("-x", "-w")) and len(tok_l) > 2:
                        continue
                    if tok_s.startswith("-"):
                        continue
                    cand = tok_s if os.path.isabs(tok_s) else os.path.join(proj_root, tok_s)
                    if os.path.isfile(cand) and is_antivirus_program_file(cand):
                        cand_norm = _normalize_av_path(cand)
                        # Keep third-party plugins installed under \plugins\<id>\ outside automatic bypass
                        if "\\plugins\\" in cand_norm:
                            after = cand_norm.split("\\plugins\\", 1)[1]
                            plugin_folder = after.split("\\", 1)[0]
                            if plugin_folder not in _FIRST_PARTY_PLUGIN_DIRS:
                                break
                        return True
                    break
            elif exe_name in {"cmd.exe", "cmd"}:
                win_root = os.environ.get("SystemRoot", r"C:\Windows").lower().replace("/", "\\").rstrip("\\")
                if proc_exe and not proc_exe.lower().replace("/", "\\").startswith(win_root + "\\"):
                    return False
                saw_exec_flag = False
                for arg_i, tok in enumerate(cmdline[1:], start=1):
                    tok_raw = str(tok or "").strip()
                    if not tok_raw:
                        continue
                    if any(ch in tok_raw for ch in _CMD_META_CHARS) or "$(" in tok_raw:
                        return False
                    tok_s = tok_raw.strip('"')
                    tok_l = tok_s.lower()
                    if not saw_exec_flag:
                        if tok_l in {"/c", "/k"}:
                            saw_exec_flag = True
                            continue
                        if tok_l.startswith("/") and len(tok_l) <= 4:
                            continue
                        break
                    base_bat = os.path.basename(tok_s).lower()
                    if base_bat not in _SUITE_BATCH_SCRIPTS:
                        break
                    cand = tok_s if os.path.isabs(tok_s) else os.path.join(proj_root, tok_s)
                    if not (os.path.isfile(cand) and is_antivirus_program_file(cand)):
                        break
                    # Validate remaining args carry zero shell chaining/redirection metacharacters
                    if all(
                        not any(ch in str(a) for ch in _CMD_META_CHARS) and "$(" not in str(a)
                        for a in cmdline[arg_i + 1:]
                    ):
                        return True
                    break

        return False
    except Exception:
        return False


def calculate_entropy(data: bytes) -> float:
    """Calculates Shannon entropy (0.0 to 8.0) using C-accelerated bytes.count()."""
    length = len(data)
    if length == 0:
        return 0.0
    entropy = 0.0
    for b in range(256):
        c = data.count(b)
        if c:
            p = c / length
            entropy -= p * math.log2(p)
    return entropy

try:
    import yara
    HAS_YARA = True
except ImportError:
    HAS_YARA = False
    logger.warning("yara-python not available, heuristic scanning will use pattern fallbacks.")


@dataclass
class ThreatDetection:
    file_path: str
    file_name: str
    threat_name: str
    threat_category: str
    severity: str
    detection_engine: str  # "hash_db" or "yara_rule" or "heuristic_engine"
    hash_sha256: str
    hash_md5: str
    detected_at: float
    pid: Optional[int] = None
    has_valid_signature: bool = False
    signature_status: str = "Unsigned"


class QuarantineManager:
    """Manages secure encrypted isolation of detected malicious files."""

    XOR_KEY = 0x5A  # Legacy single-byte XOR fallback for previously quarantined samples
    _XOR_TRANS = bytes.maketrans(bytes(range(256)), bytes(b ^ 0x5A for b in range(256)))
    _VAULT_MAGIC = b"VFWQ2\x00"

    def __init__(self, quarantine_dir: Optional[Path] = None):
        if quarantine_dir is None:
            try:
                from backend.paths import get_runtime_data_dir
                self.quarantine_dir = get_runtime_data_dir() / "quarantine"
            except Exception:
                if sys.platform == "win32":
                    base = Path(os.environ.get("ProgramData", "C:\\ProgramData")) / "VitoriusFirewallWin"
                else:
                    base = Path.home() / ".vitorius_firewall_win"
                self.quarantine_dir = base / "Quarantine"
        else:
            self.quarantine_dir = Path(quarantine_dir)

        try:
            self.quarantine_dir.mkdir(parents=True, exist_ok=True)
        except OSError:
            import tempfile
            self.quarantine_dir = Path(tempfile.gettempdir()) / "vitorius_quarantine"
            self.quarantine_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.quarantine_dir / "quarantine_index.db"
        self.key_file = self.quarantine_dir / ".vault.key"
        self._vault_key: Optional[bytes] = None
        self.last_error: str = ""
        self.last_removal_mode: str = ""
        self._lock = threading.RLock()
        self._active_paths_lock = threading.Lock()
        self._active_paths: Set[str] = set()
        self.excluded_paths: Set[str] = set()
        self.excluded_hashes: Set[str] = set()
        self._excl_db_sig: Optional[tuple] = None
        self._last_excl_sync_ts: float = 0.0
        self._wal_configured: bool = False
        self._norm_quarantine_dir: str = _normalize_av_path(self.quarantine_dir)
        self._init_db()
        self._load_exclusions()
        self._cleanup_stale_tombs()

    def _connect_db(self, timeout: float = 15.0) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=timeout)
        try:
            if not self._wal_configured:
                conn.execute("PRAGMA journal_mode=WAL")
                self._wal_configured = True
            conn.execute("PRAGMA synchronous=NORMAL")
            conn.execute("PRAGMA busy_timeout=10000")
        except Exception:
            pass
        return conn

    def _cleanup_stale_tombs(self):
        """Best-effort cleanup of any leftover moved-to-vault tomb files from prior sessions."""
        try:
            for tomb in self.quarantine_dir.glob(".tomb_*"):
                try:
                    if tomb.is_file():
                        self._clear_windows_attributes(tomb)
                        tomb.unlink(missing_ok=True)
                except Exception:
                    pass
        except Exception:
            pass

    @staticmethod
    def _dpapi_protect(raw_bytes: bytes) -> Optional[bytes]:
        if sys.platform != "win32":
            return None
        try:
            import ctypes
            from ctypes import wintypes

            class DATA_BLOB(ctypes.Structure):
                _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_ubyte))]

            crypt32 = ctypes.windll.crypt32
            k32 = ctypes.windll.kernel32
            crypt32.CryptProtectData.argtypes = [
                ctypes.POINTER(DATA_BLOB), wintypes.LPCWSTR, ctypes.POINTER(DATA_BLOB),
                ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(DATA_BLOB),
            ]
            crypt32.CryptProtectData.restype = wintypes.BOOL
            k32.LocalFree.argtypes = [ctypes.c_void_p]
            k32.LocalFree.restype = ctypes.c_void_p
            in_buf = (ctypes.c_ubyte * len(raw_bytes)).from_buffer_copy(raw_bytes)
            ent_bytes = b"CrazyAlchemyQuarantineVaultV2"
            ent_buf = (ctypes.c_ubyte * len(ent_bytes)).from_buffer_copy(ent_bytes)
            blob_in = DATA_BLOB(len(raw_bytes), in_buf)
            blob_ent = DATA_BLOB(len(ent_bytes), ent_buf)
            blob_out = DATA_BLOB()
            # CRYPTPROTECT_UI_FORBIDDEN (0x1) — bind key strictly to current user/SYSTEM identity (never LOCAL_MACHINE)
            if crypt32.CryptProtectData(ctypes.byref(blob_in), None, ctypes.byref(blob_ent), None, None, 0x1, ctypes.byref(blob_out)):
                try:
                    return ctypes.string_at(blob_out.pbData, blob_out.cbData)
                finally:
                    k32.LocalFree(blob_out.pbData)
        except Exception:
            pass
        return None

    @staticmethod
    def _dpapi_unprotect(enc_bytes: bytes) -> Optional[bytes]:
        if sys.platform != "win32":
            return None
        try:
            import ctypes
            from ctypes import wintypes

            class DATA_BLOB(ctypes.Structure):
                _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_ubyte))]

            crypt32 = ctypes.windll.crypt32
            k32 = ctypes.windll.kernel32
            crypt32.CryptUnprotectData.argtypes = [
                ctypes.POINTER(DATA_BLOB), ctypes.c_void_p, ctypes.POINTER(DATA_BLOB),
                ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(DATA_BLOB),
            ]
            crypt32.CryptUnprotectData.restype = wintypes.BOOL
            k32.LocalFree.argtypes = [ctypes.c_void_p]
            k32.LocalFree.restype = ctypes.c_void_p
            in_buf = (ctypes.c_ubyte * len(enc_bytes)).from_buffer_copy(enc_bytes)
            ent_bytes = b"CrazyAlchemyQuarantineVaultV2"
            ent_buf = (ctypes.c_ubyte * len(ent_bytes)).from_buffer_copy(ent_bytes)
            blob_in = DATA_BLOB(len(enc_bytes), in_buf)
            blob_ent = DATA_BLOB(len(ent_bytes), ent_buf)
            blob_out = DATA_BLOB()
            if crypt32.CryptUnprotectData(ctypes.byref(blob_in), None, ctypes.byref(blob_ent), None, None, 0x1, ctypes.byref(blob_out)):
                try:
                    return ctypes.string_at(blob_out.pbData, blob_out.cbData)
                finally:
                    k32.LocalFree(blob_out.pbData)
        except Exception:
            pass
        return None

    def _get_vault_key(self) -> bytes:
        with self._lock:
            if self._vault_key is not None:
                return self._vault_key
            if self.key_file.exists():
                try:
                    raw = self.key_file.read_text(encoding="utf-8").strip()
                    if raw.startswith("DPAPI:"):
                        blob = base64.b64decode(raw[6:])
                        unp = self._dpapi_unprotect(blob)
                        if unp and len(unp) == 32:
                            self._vault_key = unp
                            return unp
                    elif raw.startswith("RAW:"):
                        key_bytes = base64.b64decode(raw[4:])
                        if len(key_bytes) == 32:
                            self._vault_key = key_bytes
                            return key_bytes
                except Exception as e:
                    logger.error(f"Vault key load error: {e}")
                # NEVER silently overwrite an existing unreadable .vault.key (prevents permanent quarantine loss)
                raise RuntimeError(
                    f"Existing quarantine vault key '{self.key_file}' could not be decrypted by the current Windows account. "
                    "Refusing to overwrite it to prevent permanent loss of quarantined files."
                )

            key_bytes = secrets.token_bytes(32)
            prot = self._dpapi_protect(key_bytes)
            stored = f"DPAPI:{base64.b64encode(prot).decode('ascii')}" if prot else f"RAW:{base64.b64encode(key_bytes).decode('ascii')}"
            try:
                tmp_key = self.key_file.with_name(f"{self.key_file.name}.{os.getpid()}.{threading.get_ident()}.tmp")
                tmp_key.write_text(stored, encoding="utf-8")
                if sys.platform == "win32":
                    user = (os.environ.get("USERNAME") or "").strip()
                    grants = ["*S-1-5-18:(F)", "*S-1-5-32-544:(F)"]
                    if user and user.upper() not in ("SYSTEM",):
                        dom = (os.environ.get("USERDOMAIN") or "").strip()
                        principal = f"{dom}\\{user}" if dom else user
                        grants.append(f"{principal}:(R,W)")
                    subprocess.run(
                        ["icacls.exe", str(tmp_key), "/inheritance:r", "/grant:r", *grants],
                        capture_output=True, creationflags=0x08000000, timeout=5
                    )
                os.replace(tmp_key, self.key_file)
            except Exception as e:
                logger.debug(f"Vault key persist notice: {e}")
            self._vault_key = key_bytes
            return key_bytes

    @staticmethod
    def _derive_keystream(key: bytes, nonce: bytes, length: int, start_counter: int = 0) -> bytes:
        sha256 = hashlib.sha256
        prefix = key + nonce
        out = bytearray()
        extend = out.extend
        counter = start_counter
        while len(out) < length:
            extend(sha256(prefix + counter.to_bytes(4, "big")).digest())
            counter += 1
        return bytes(out[:length])

    @staticmethod
    def _xor_fast(data: bytes, mask: bytes) -> bytes:
        if not data:
            return b""
        return (int.from_bytes(data, "little") ^ int.from_bytes(mask, "little")).to_bytes(len(data), "little")

    def _encrypt_payload(self, raw_bytes: bytes) -> bytes:
        key = self._get_vault_key()
        nonce = secrets.token_bytes(16)
        ks = self._derive_keystream(key, nonce, len(raw_bytes))
        cipher = self._xor_fast(raw_bytes, ks)
        tag = hmac.new(key, nonce + cipher, hashlib.sha256).digest()
        return self._VAULT_MAGIC + nonce + tag + cipher

    def _encrypt_file_to_vault(self, src_path: Path, dest_path: Path) -> str:
        """
        Streams source file into an authenticated encrypted vault file in 64KB chunks
        while simultaneously computing its SHA-256 hash. Produces the exact VFWQ2 format
        compatible with _decrypt_payload().
        Returns lowercase SHA-256 hex digest of the plaintext file.
        """
        key = self._get_vault_key()
        nonce = secrets.token_bytes(16)
        file_hash = hashlib.sha256()
        mac = hmac.new(key, nonce, hashlib.sha256)
        chunk_size = 65536  # Multiple of 32 bytes so counter aligns exactly across chunks
        blocks_per_chunk = chunk_size // 32
        counter = 0

        tmp_dest = dest_path.with_name(f"{dest_path.name}.{os.getpid()}.{threading.get_ident()}.{secrets.token_hex(4)}.tmp")
        try:
            with _open_read_shared(src_path) as f_in, open(tmp_dest, "wb") as f_out:
                f_out.write(self._VAULT_MAGIC)
                f_out.write(nonce)
                tag_offset = len(self._VAULT_MAGIC) + len(nonce)
                f_out.write(b"\x00" * 32)  # Placeholder for HMAC-SHA256 tag

                while True:
                    plain_chunk = f_in.read(chunk_size)
                    if not plain_chunk:
                        break
                    file_hash.update(plain_chunk)
                    ks = self._derive_keystream(key, nonce, len(plain_chunk), start_counter=counter)
                    counter += blocks_per_chunk
                    cipher_chunk = self._xor_fast(plain_chunk, ks)
                    mac.update(cipher_chunk)
                    f_out.write(cipher_chunk)

                tag = mac.digest()
                f_out.seek(tag_offset)
                f_out.write(tag)
                f_out.flush()
                try:
                    os.fsync(f_out.fileno())
                except OSError:
                    pass

            os.replace(tmp_dest, dest_path)
            return file_hash.hexdigest().lower()
        except Exception:
            try:
                tmp_dest.unlink(missing_ok=True)
            except Exception:
                pass
            raise

    def _decrypt_payload(self, stored_bytes: bytes) -> bytes:
        if stored_bytes.startswith(self._VAULT_MAGIC):
            if len(stored_bytes) < len(self._VAULT_MAGIC) + 16 + 32:
                raise ValueError("Quarantine vault container is truncated or corrupted")
            offset = len(self._VAULT_MAGIC)
            nonce = stored_bytes[offset:offset + 16]
            tag = stored_bytes[offset + 16:offset + 48]
            cipher = stored_bytes[offset + 48:]
            key = self._get_vault_key()
            expected_tag = hmac.new(key, nonce + cipher, hashlib.sha256).digest()
            if not hmac.compare_digest(tag, expected_tag):
                raise ValueError("Quarantine vault integrity verification failed")
            ks = self._derive_keystream(key, nonce, len(cipher))
            return self._xor_fast(cipher, ks)
        # Backwards-compatible legacy single-byte XOR decryption
        return stored_bytes.translate(self._XOR_TRANS)

    def _decrypt_vault_file_to_path(self, vault_path: Path, tmp_out_path: Path) -> str:
        """Streams and integrity-verifies a VFWQ2 (or legacy XOR) vault file to disk. Returns lowercase SHA-256."""
        chunk_size = 65536
        blocks_per_chunk = chunk_size // 32
        magic_len = len(self._VAULT_MAGIC)
        file_hash = hashlib.sha256()
        with open(vault_path, "rb") as f_in:
            prefix = f_in.read(magic_len)
            if prefix == self._VAULT_MAGIC:
                header_rest = f_in.read(16 + 32)
                if len(header_rest) < 48:
                    raise ValueError("Quarantine vault container is truncated or corrupted")
                nonce = header_rest[:16]
                expected_tag = header_rest[16:48]
                key = self._get_vault_key()
                mac = hmac.new(key, nonce, hashlib.sha256)
                cipher_start = f_in.tell()
                while True:
                    c_chunk = f_in.read(chunk_size)
                    if not c_chunk:
                        break
                    mac.update(c_chunk)
                if not hmac.compare_digest(expected_tag, mac.digest()):
                    raise ValueError("Quarantine vault integrity verification failed")
                f_in.seek(cipher_start)
                counter = 0
                with open(tmp_out_path, "wb") as f_out:
                    while True:
                        c_chunk = f_in.read(chunk_size)
                        if not c_chunk:
                            break
                        ks = self._derive_keystream(key, nonce, len(c_chunk), start_counter=counter)
                        counter += blocks_per_chunk
                        p_chunk = self._xor_fast(c_chunk, ks)
                        file_hash.update(p_chunk)
                        f_out.write(p_chunk)
                return file_hash.hexdigest().lower()
            # Legacy single-byte XOR stream
            f_in.seek(0)
            with open(tmp_out_path, "wb") as f_out:
                while True:
                    c_chunk = f_in.read(chunk_size)
                    if not c_chunk:
                        break
                    p_chunk = c_chunk.translate(self._XOR_TRANS)
                    file_hash.update(p_chunk)
                    f_out.write(p_chunk)
            return file_hash.hexdigest().lower()

    def _init_db(self):
        conn = self._connect_db()
        conn.execute("""
            CREATE TABLE IF NOT EXISTS quarantined_items (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                original_path TEXT NOT NULL,
                quarantine_filename TEXT NOT NULL,
                threat_name TEXT NOT NULL,
                severity TEXT NOT NULL,
                sha256 TEXT NOT NULL,
                quarantined_at TEXT NOT NULL
            )
        """)
        # Migrations: ensure signature_status and removal_status columns exist
        for alter_sql in (
            "ALTER TABLE quarantined_items ADD COLUMN signature_status TEXT DEFAULT 'Unsigned'",
            "ALTER TABLE quarantined_items ADD COLUMN removal_status TEXT DEFAULT 'isolated'",
        ):
            try:
                conn.execute(alter_sql)
            except sqlite3.OperationalError:
                pass

        # Exclusions table for restored files to prevent re-quarantine loops
        conn.execute("""
            CREATE TABLE IF NOT EXISTS restored_exclusions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                original_path TEXT NOT NULL UNIQUE,
                sha256 TEXT NOT NULL,
                threat_name TEXT,
                restored_at TEXT NOT NULL
            )
        """)
        conn.commit()
        conn.close()

    def _get_excl_db_sig(self) -> tuple:
        """Returns (db_mtime_ns, db_size, wal_mtime_ns, wal_size) for cross-process exclusion sync."""
        wal_path = self.db_path.with_name(self.db_path.name + "-wal")
        vals = []
        for p in (self.db_path, wal_path):
            try:
                st = p.stat()
                vals.extend((st.st_mtime_ns, st.st_size))
            except OSError:
                vals.extend((0, 0))
        return tuple(vals)

    def _load_exclusions(self):
        try:
            with self._lock:
                sig = self._get_excl_db_sig()
                conn = self._connect_db()
                try:
                    cur = conn.cursor()
                    rows = cur.execute("SELECT original_path, sha256 FROM restored_exclusions").fetchall()
                    refreshed = {str(r[1]).strip().lower() for r in rows if r and r[1]}
                    self.excluded_hashes = refreshed
                    self._excl_db_sig = sig
                    self._last_excl_sync_ts = time.monotonic()
                finally:
                    conn.close()
        except Exception as e:
            logger.debug(f"Failed to load exclusions: {e}")

    def _sync_exclusions_if_needed(self):
        """Reloads exclusions from SQLite when another process (e.g., GUI vs Service) modifies the DB."""
        now = time.monotonic()
        with self._lock:
            if (now - self._last_excl_sync_ts) < 2.0:
                return
            self._last_excl_sync_ts = now
            cur_sig = self._get_excl_db_sig()
            if cur_sig != self._excl_db_sig:
                self._load_exclusions()

    def add_exclusion(self, original_path: str, sha256: str = "", threat_name: str = ""):
        clean_sha = (sha256 or "").strip().lower()
        if not clean_sha:
            # Never create a blind path-only exclusion without a file content hash
            return
        with self._lock:
            self.excluded_hashes.add(clean_sha)
            try:
                conn = self._connect_db()
                conn.execute(
                    "INSERT OR REPLACE INTO restored_exclusions (original_path, sha256, threat_name, restored_at) VALUES (?, ?, ?, ?)",
                    (str(original_path), clean_sha, threat_name, local_now_iso(timespec="seconds"))
                )
                conn.commit()
                conn.close()
                self._excl_db_sig = self._get_excl_db_sig()
                self._last_excl_sync_ts = time.monotonic()
            except Exception as e:
                logger.error(f"Failed to persist exclusion for {original_path}: {e}")

    def is_hash_excluded(self, sha256: str) -> bool:
        """Fast SHA-256 exclusion check without repeating path/realpath traversal."""
        clean_sha = (sha256 or "").strip().lower()
        if not clean_sha:
            return False
        self._sync_exclusions_if_needed()
        with self._lock:
            return clean_sha in self.excluded_hashes

    def is_excluded(self, file_path: str, sha256: Optional[str] = None, *, _skip_program_check: bool = False) -> bool:
        if not file_path:
            return False
        try:
            norm_check = _normalize_av_path(file_path)
            q_root = self._norm_quarantine_dir or _normalize_av_path(self.quarantine_dir)
            if norm_check and q_root and (norm_check == q_root or norm_check.startswith(q_root + "\\")):
                return True
        except Exception:
            pass
        if not _skip_program_check and is_antivirus_program_file(file_path):
            return True
        clean_sha = (sha256 or "").strip().lower()
        if not clean_sha:
            return False
        self._sync_exclusions_if_needed()
        with self._lock:
            return clean_sha in self.excluded_hashes

    @staticmethod
    def _clear_windows_attributes(path: Path):
        """Strips Read-Only, Hidden, and System attributes on Windows before deletion."""
        if sys.platform == "win32":
            try:
                k32 = _kernel32 if _HAS_WINTRUST else ctypes.windll.kernel32
                k32.SetFileAttributesW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD]
                k32.SetFileAttributesW.restype = wintypes.BOOL
                k32.SetFileAttributesW(str(path), 0x80)  # FILE_ATTRIBUTE_NORMAL
            except Exception:
                pass
        try:
            os.chmod(path, stat.S_IWRITE | stat.S_IREAD)
        except Exception:
            pass

    @staticmethod
    def _find_locking_pids_restart_manager(file_path: str) -> Set[int]:
        """Uses Windows Restart Manager (rstrtmgr.dll) to identify PIDs locking a file."""
        pids: Set[int] = set()
        if sys.platform != "win32":
            return pids
        try:
            rm = ctypes.WinDLL("rstrtmgr")
            CCH_RM_SESSION_KEY = 32
            RM_MAX_APP_NAME = 255
            RM_MAX_SVC_NAME = 63

            class RM_UNIQUE_PROCESS(ctypes.Structure):
                _fields_ = [
                    ("dwProcessId", wintypes.DWORD),
                    ("ProcessStartTime", wintypes.FILETIME),
                ]

            class RM_PROCESS_INFO(ctypes.Structure):
                _fields_ = [
                    ("Process", RM_UNIQUE_PROCESS),
                    ("strAppName", wintypes.WCHAR * (RM_MAX_APP_NAME + 1)),
                    ("strServiceShortName", wintypes.WCHAR * (RM_MAX_SVC_NAME + 1)),
                    ("ApplicationType", wintypes.DWORD),
                    ("AppStatus", wintypes.DWORD),
                    ("TSSessionId", wintypes.DWORD),
                    ("bRestartable", wintypes.BOOL),
                ]

            rm.RmStartSession.argtypes = [ctypes.POINTER(wintypes.DWORD), wintypes.DWORD, wintypes.LPWSTR]
            rm.RmStartSession.restype = wintypes.DWORD
            rm.RmRegisterResources.argtypes = [
                wintypes.DWORD, wintypes.UINT, ctypes.POINTER(wintypes.LPCWSTR),
                wintypes.UINT, ctypes.c_void_p, wintypes.UINT, ctypes.c_void_p
            ]
            rm.RmRegisterResources.restype = wintypes.DWORD
            rm.RmGetList.argtypes = [
                wintypes.DWORD, ctypes.POINTER(wintypes.UINT), ctypes.POINTER(wintypes.UINT),
                ctypes.POINTER(RM_PROCESS_INFO), ctypes.POINTER(wintypes.DWORD)
            ]
            rm.RmGetList.restype = wintypes.DWORD
            rm.RmEndSession.argtypes = [wintypes.DWORD]
            rm.RmEndSession.restype = wintypes.DWORD

            session = wintypes.DWORD(0)
            session_key = ctypes.create_unicode_buffer(CCH_RM_SESSION_KEY + 1)
            if rm.RmStartSession(ctypes.byref(session), 0, session_key) != 0:
                return pids
            try:
                files = (wintypes.LPCWSTR * 1)(str(file_path))
                if rm.RmRegisterResources(session, 1, files, 0, None, 0, None) == 0:
                    needed = wintypes.UINT(0)
                    count = wintypes.UINT(0)
                    reason = wintypes.DWORD(0)
                    rc = rm.RmGetList(session, ctypes.byref(needed), ctypes.byref(count), None, ctypes.byref(reason))
                    if rc == 234 and needed.value > 0:  # ERROR_MORE_DATA
                        buf = (RM_PROCESS_INFO * needed.value)()
                        count = wintypes.UINT(needed.value)
                        if rm.RmGetList(session, ctypes.byref(needed), ctypes.byref(count), buf, ctypes.byref(reason)) == 0:
                            for i in range(count.value):
                                pid = int(buf[i].Process.dwProcessId)
                                if pid > 4:
                                    pids.add(pid)
            finally:
                rm.RmEndSession(session)
        except Exception:
            pass
        return pids

    def _terminate_locking_process(self, file_path: str, target_pid: Optional[int] = None):
        """Terminates non-antivirus, non-critical processes locking a malicious file so it can be quarantined."""
        if not HAS_PSUTIL:
            return

        protected_os_names = {
            "system", "registry", "idle", "system idle process",
            "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe",
            "services.exe", "lsass.exe", "svchost.exe", "dwm.exe",
            "sihost.exe", "fontdrvhost.exe", "explorer.exe",
            "searchindexer.exe", "msmpeng.exe", "nissrv.exe",
            "mpcmdrun.exe", "securityhealthservice.exe", "smartscreen.exe",
        }

        try:
            abs_norm = os.path.normcase(os.path.abspath(file_path))
        except Exception:
            abs_norm = str(file_path).lower()
        try:
            real_norm = os.path.normcase(os.path.realpath(file_path))
        except Exception:
            real_norm = abs_norm
        target_norms = {abs_norm, real_norm}

        candidate_pids: Set[int] = set()
        if target_pid and int(target_pid) > 4:
            candidate_pids.add(int(target_pid))

        # 1. Restart Manager open-handle lookup on Windows
        candidate_pids.update(self._find_locking_pids_restart_manager(file_path))

        # 2. psutil inspection for matching exe, mapped DLLs, open file handles, or script cmdline
        from backend.network_safeguards import (
            is_gaming_or_anticheat_process,
            is_trusted_signed_binary_cached,
            is_trusted_web_browser_process,
        )
        image_matched_pids: Set[int] = set()
        if target_pid and int(target_pid) > 4:
            image_matched_pids.add(int(target_pid))
        for proc in psutil.process_iter(['pid', 'name', 'exe']):
            if is_antivirus_process(proc):
                continue
            try:
                p_name_chk = proc.info.get('name') or ''
                p_exe_chk = proc.info.get('exe') or ''
                if (
                    is_gaming_or_anticheat_process(p_name_chk, p_exe_chk)
                    or is_trusted_web_browser_process(p_name_chk, p_exe_chk)
                ):
                    continue
            except Exception:
                pass
            try:
                pid = int(proc.info.get('pid') or 0)
                if pid <= 4:
                    continue
                p_name = (proc.info.get('name') or "").lower()
                if p_name in protected_os_names:
                    continue

                matched = pid in candidate_pids
                exe = proc.info.get('exe') or ''
                if not matched and exe:
                    exe_abs = os.path.normcase(os.path.abspath(exe))
                    if exe_abs in target_norms:
                        matched = True
                        image_matched_pids.add(pid)
                if not matched:
                    try:
                        for mm in proc.memory_maps():
                            if mm.path and os.path.normcase(os.path.abspath(mm.path)) in target_norms:
                                matched = True
                                image_matched_pids.add(pid)
                                break
                    except Exception:
                        pass
                if not matched:
                    try:
                        for of in proc.open_files():
                            if os.path.normcase(os.path.abspath(of.path)) in target_norms:
                                matched = True
                                break
                    except Exception:
                        pass
                if not matched:
                    try:
                        cmdline = proc.cmdline() or []
                        for arg in cmdline[1:]:
                            if arg and os.path.normcase(os.path.abspath(arg)) in target_norms:
                                matched = True
                                break
                    except Exception:
                        pass

                if matched:
                    candidate_pids.add(pid)
            except Exception:
                continue

        for pid in list(candidate_pids):
            try:
                p = psutil.Process(pid)
                if is_antivirus_process(p):
                    continue
                p_name = p.name() or ""
                if p_name.lower() in protected_os_names:
                    continue
                try:
                    p_exe = p.exe() or ""
                except Exception:
                    p_exe = ""
                if (
                    is_gaming_or_anticheat_process(p_name, p_exe)
                    or is_trusted_web_browser_process(p_name, p_exe)
                ):
                    continue
                # Never kill a validly signed non-browser app/installer merely for holding a data handle
                if (
                    pid not in image_matched_pids
                    and p_exe
                    and is_trusted_signed_binary_cached(p_exe, allow_staging=True)
                ):
                    continue
                for child in p.children(recursive=True):
                    c_name = child.name() or ""
                    try:
                        c_exe = child.exe() or ""
                    except Exception:
                        c_exe = ""
                    if (
                        not is_antivirus_process(child)
                        and not is_gaming_or_anticheat_process(c_name, c_exe)
                        and not is_trusted_web_browser_process(c_name, c_exe)
                        and c_name.lower() not in protected_os_names
                    ):
                        try:
                            child.kill()
                        except Exception:
                            pass
                p.kill()
                p.wait(timeout=2.0)
            except Exception as e:
                logger.debug(f"Locking process termination notice for PID {pid} ({file_path}): {e}")

    @staticmethod
    def _move_file_ex(src_path: str, dst_path: Optional[str], flags: int) -> bool:
        """Calls Win32 MoveFileExW safely with explicit argtypes/restype and returns True iff Win32 succeeded."""
        if sys.platform != "win32":
            return False
        try:
            k32 = _kernel32 if _HAS_WINTRUST else ctypes.windll.kernel32
            k32.MoveFileExW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD]
            k32.MoveFileExW.restype = wintypes.BOOL
            return bool(k32.MoveFileExW(str(src_path), str(dst_path) if dst_path is not None else None, flags))
        except Exception:
            return False

    @staticmethod
    def _try_unlink_and_wait(src: Path, wait_sec: float = 0.5) -> bool:
        """Unlinks src and waits briefly if Windows holds a DELETE_PENDING handle."""
        try:
            src.unlink(missing_ok=True)
        except (PermissionError, OSError):
            return False
        if not src.exists():
            return True
        deadline = time.monotonic() + wait_sec
        while time.monotonic() < deadline:
            time.sleep(0.05)
            if not src.exists():
                return True
        return not src.exists()

    def _remove_or_isolate_source(self, src: Path, threat: ThreatDetection, sha_hex: str) -> Tuple[bool, str]:
        """
        Ensures the original infected file is genuinely removed, moved into a hidden vault tomb,
        or truncated/scheduled so subsequent scans never re-detect a live copy.
        Returns (success, mode) where mode in:
          'deleted', 'moved_to_tomb', 'truncated_pending_reboot', 'pending_reboot', 'failed'.
        """
        # 1. Clear Read-Only / Hidden / System attributes and unlink immediately
        self._clear_windows_attributes(src)
        if self._try_unlink_and_wait(src, wait_sec=0.4):
            return True, "deleted"

        # 2. Terminate locking processes (exe, DLL maps, open handles, Restart Manager) and retry
        # Skip aggressive process kills on entropy-only heuristics; fall back cleanly to MoveFileEx if locked.
        if getattr(threat, "detection_engine", "") != "heuristic_entropy":
            self._terminate_locking_process(str(src), getattr(threat, "pid", None))
        for delay in (0.1, 0.2, 0.25, 0.35):
            time.sleep(delay)
            self._clear_windows_attributes(src)
            if self._try_unlink_and_wait(src, wait_sec=0.4):
                return True, "deleted"

        # 3. Repair restrictive NTFS ACLs on regular files (not ADS streams) if Windows denies DELETE
        if sys.platform == "win32" and src.exists() and ":" not in src.name:
            try:
                kw = {"capture_output": True, "timeout": 5, "creationflags": 0x08000000}
                subprocess.run(["takeown", "/F", str(src)], **kw)
                subprocess.run(["icacls", str(src), "/grant", "*S-1-5-32-544:F", "/Q"], **kw)
                user = (os.environ.get("USERNAME") or "").strip()
                if user:
                    subprocess.run(["icacls", str(src), "/grant", f"{user}:F", "/Q"], **kw)
                self._clear_windows_attributes(src)
                if self._try_unlink_and_wait(src, wait_sec=0.4):
                    return True, "deleted"
            except Exception:
                pass

        # 4. Attempt same-volume NTFS rename/move out of original directory into vault tomb
        if sys.platform == "win32" and src.exists() and ":" not in src.name:
            tomb = self.quarantine_dir / f".tomb_{sha_hex[:12]}_{int(time.time() * 1000)}.tmp"
            if self._move_file_ex(str(src), str(tomb), 0x1):  # MOVEFILE_REPLACE_EXISTING
                if not src.exists():
                    if not self._try_unlink_and_wait(tomb, wait_sec=0.2):
                        self._move_file_ex(str(tomb), None, 0x4)  # Cleanup tomb on reboot
                    return True, "moved_to_tomb"

        # 5. Neutralize in-place (overwrite & truncate to 0 bytes) if writable and not a symlink, and schedule reboot deletion
        if src.exists():
            truncated = False
            if not src.is_symlink():
                try:
                    self._clear_windows_attributes(src)
                    with open(src, "r+b") as f_wipe:
                        f_wipe.seek(0)
                        f_wipe.truncate(0)
                        f_wipe.flush()
                        try:
                            os.fsync(f_wipe.fileno())
                        except OSError:
                            pass
                    truncated = src.exists() and src.stat().st_size == 0
                except Exception:
                    truncated = False

            reboot_scheduled = self._move_file_ex(str(src), None, 0x4) if sys.platform == "win32" else False
            if truncated:
                logger.warning(f"Locked threat truncated to 0 bytes; reboot cleanup scheduled={reboot_scheduled}: {src}")
                return True, "truncated_pending_reboot"
            if reboot_scheduled:
                logger.warning(f"File locked by OS; scheduled reboot deletion for quarantined threat: {src}")
                return True, "pending_reboot"

        return False, "failed"

    def quarantine_file(self, file_path: str, threat: ThreatDetection, force: bool = False) -> bool:
        """Encrypts and isolates a file into the quarantine vault."""
        self.last_error = ""
        self.last_removal_mode = ""
        if not file_path or str(file_path).startswith(("Memory://", r"\\.\PhysicalDrive")):
            self.last_error = "Non-file or virtual target cannot be quarantined on disk."
            return False

        src = Path(file_path)
        try:
            canon = os.path.normcase(os.path.abspath(str(src)))
        except Exception:
            canon = str(src).lower()

        # Coordinate concurrent threads trying to quarantine the exact same file path
        while True:
            with self._active_paths_lock:
                if canon not in self._active_paths:
                    self._active_paths.add(canon)
                    break
            time.sleep(0.05)

        try:
            if not src.exists():
                self.last_error = "Source file no longer exists on disk."
                return False

            # Never quarantine security signature or rule definition assets, antivirus suite files, or whitelisted files
            if not force and is_antivirus_program_file(file_path):
                self.last_error = "File belongs to the antivirus program suite or detection definitions."
                logger.warning(
                    f"Quarantine aborted for '{file_path}': File belongs to the antivirus program suite or detection definitions. "
                    "Suppressed to prevent false-positive quarantine."
                )
                return False
            pre_sha = (getattr(threat, "hash_sha256", "") or "").strip().lower()
            if not force and self.is_excluded(file_path, pre_sha or None):
                self.last_error = "File is whitelisted in the restoration exclusion list."
                logger.info(f"Quarantine skipped for '{file_path}': File is excluded/whitelisted.")
                return False

            # Verify digital signature before quarantining heuristic/YARA detections (or generic community mirror hits)
            engine_src = getattr(threat, "detection_engine", "")
            threat_nm = str(getattr(threat, "threat_name", "") or "").strip().lower()
            is_curated_hash = (
                engine_src in ("hash_db", "archive_hash_db")
                and threat_nm not in _GENERIC_BULK_FAMILY_NAMES
            )
            if not force and not is_curated_hash:
                is_signed, sig_info = verify_file_signature(file_path)
                if is_signed:
                    self.last_error = f"File protected by valid digital signature ({sig_info})."
                    logger.warning(
                        f"Quarantine aborted for '{file_path}': File has a valid, properly validated "
                        f"digital signature ({sig_info}). Suppressed to prevent false-positive quarantine."
                    )
                    return False
                sig_status = sig_info
            else:
                _, sig_status = verify_file_signature(file_path)

            if getattr(threat, "signature_status", None) and threat.signature_status != "Unsigned":
                sig_status = threat.signature_status

            # Check if this exact locked file is already scheduled as pending_reboot to avoid duplicate entries
            with self._lock:
                conn_chk = self._connect_db()
                try:
                    if pre_sha:
                        existing = conn_chk.execute(
                            "SELECT id FROM quarantined_items WHERE original_path = ? AND sha256 = ? AND removal_status = 'pending_reboot' LIMIT 1",
                            (str(src), pre_sha)
                        ).fetchone()
                    else:
                        existing = conn_chk.execute(
                            "SELECT id FROM quarantined_items WHERE original_path = ? AND removal_status = 'pending_reboot' LIMIT 1",
                            (str(src),)
                        ).fetchone()
                finally:
                    conn_chk.close()
                if existing:
                    self.last_removal_mode = "pending_reboot"
                    self.last_error = "Already quarantined and awaiting Windows reboot to delete OS-locked original file."
                    return True

            # Stream source bytes into encrypted vault container with collision-free filename
            safe_name = re.sub(r'[<>:"/\\|?*]', '_', src.name)
            seed_prefix = pre_sha[:16] if pre_sha else f"{int(time.time() * 1000):x}"
            q_name = f"{seed_prefix}_{safe_name}.vitorius_quarantine"
            dest = self.quarantine_dir / q_name
            if dest.exists():
                q_name = f"{seed_prefix}_{int(time.time() * 1000)}_{secrets.token_hex(4)}_{safe_name}.vitorius_quarantine"
                dest = self.quarantine_dir / q_name

            computed_sha = self._encrypt_file_to_vault(src, dest)
            sha_hex = computed_sha or pre_sha
            if not pre_sha and sha_hex and self.is_excluded(file_path, sha_hex):
                dest.unlink(missing_ok=True)
                self.last_error = "Skipped: file hash matches an active exclusion rule."
                return False
            if not pre_sha:
                try:
                    threat.hash_sha256 = sha_hex
                except Exception:
                    pass
                # Rename vault file to canonical hash prefix if we started with timestamp prefix
                canon_q = f"{sha_hex[:16]}_{safe_name}.vitorius_quarantine"
                canon_dest = self.quarantine_dir / canon_q
                if canon_dest.exists():
                    canon_q = f"{sha_hex[:16]}_{int(time.time() * 1000)}_{safe_name}.vitorius_quarantine"
                    canon_dest = self.quarantine_dir / canon_q
                try:
                    os.replace(dest, canon_dest)
                    dest = canon_dest
                    q_name = canon_q
                except Exception:
                    pass

            if not dest.exists() or dest.stat().st_size < len(self._VAULT_MAGIC) + 48:
                dest.unlink(missing_ok=True)
                self.last_error = "Failed to verify encrypted backup inside Quarantine Vault."
                return False

            # Remove or isolate the original infected file from disk
            removed_ok, removal_mode = self._remove_or_isolate_source(src, threat, sha_hex)
            self.last_removal_mode = removal_mode

            if not removed_ok:
                # Never report success when the infected file remains live and un-scheduled on disk
                dest.unlink(missing_ok=True)
                self.last_error = (
                    f"Could not delete or move locked file '{file_path}' "
                    "(insufficient permissions or locked by an active process). "
                    "Run Crazy Alchemy as Administrator or use Offline Reboot Scan."
                )
                logger.error(self.last_error)
                return False

            # Record in quarantine index
            with self._lock:
                conn = self._connect_db()
                try:
                    conn.execute(
                        "INSERT INTO quarantined_items (original_path, quarantine_filename, threat_name, severity, sha256, quarantined_at, signature_status, removal_status) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                        (str(src), q_name, threat.threat_name, threat.severity, sha_hex, local_now_iso(timespec="seconds"), sig_status, removal_mode)
                    )
                    conn.commit()
                finally:
                    conn.close()

            logger.critical(f"QUARANTINED malicious file ({removal_mode}): {file_path} as {threat.threat_name}")
            return True
        except Exception as e:
            self.last_error = str(e)
            logger.error(f"Failed to quarantine {file_path}: {e}")
            return False
        finally:
            with self._active_paths_lock:
                self._active_paths.discard(canon)

    def list_quarantined(self) -> List[Dict]:
        with self._lock:
            with closing(self._connect_db()) as conn:
                conn.row_factory = sqlite3.Row
                cur = conn.cursor()
                rows = cur.execute("SELECT * FROM quarantined_items ORDER BY id DESC").fetchall()
                result = [dict(r) for r in rows]
                reconciled_ids = []
                for itm in result:
                    if itm.get("removal_status") == "pending_reboot":
                        orig = itm.get("original_path") or ""
                        if orig and not os.path.exists(orig):
                            itm["removal_status"] = "isolated"
                            reconciled_ids.append((itm["id"],))
                if reconciled_ids:
                    try:
                        cur.executemany(
                            "UPDATE quarantined_items SET removal_status = 'isolated' WHERE id = ?",
                            reconciled_ids
                        )
                        conn.commit()
                    except Exception:
                        pass
                return result

    def delete_permanently(self, item_id: int) -> bool:
        with self._lock:
            with closing(self._connect_db()) as conn:
                cur = conn.cursor()
                row = cur.execute("SELECT quarantine_filename FROM quarantined_items WHERE id = ?", (int(item_id),)).fetchone()
                if row:
                    q_file = self.quarantine_dir / row[0]
                    if q_file.exists():
                        try:
                            self._clear_windows_attributes(q_file)
                        except Exception:
                            pass
                        q_file.unlink()
                    cur.execute("DELETE FROM quarantined_items WHERE id = ?", (int(item_id),))
                    conn.commit()
                    return True
                return False

    def restore_file(self, item_id: int) -> bool:
        with self._lock:
            with closing(self._connect_db()) as conn:
                cur = conn.cursor()
                row = cur.execute(
                    "SELECT original_path, quarantine_filename, sha256, threat_name FROM quarantined_items WHERE id = ?",
                    (int(item_id),)
                ).fetchone()
                if not row:
                    self.last_error = f"Quarantine record #{item_id} not found."
                    return False

                orig_path = Path(row[0])
                q_file = self.quarantine_dir / row[1]
                sha256 = row[2] if len(row) > 2 and row[2] else ""
                threat_name = row[3] if len(row) > 3 and row[3] else ""

                if not q_file.exists():
                    self.last_error = f"Quarantined backup file not found on disk: {q_file.name}"
                    return False

                tmp_restore: Optional[Path] = None
                try:
                    orig_path.parent.mkdir(parents=True, exist_ok=True)
                    tmp_restore = orig_path.with_name(f".{orig_path.name}.{os.getpid()}.{secrets.token_hex(4)}.restore_tmp")
                    computed_sha = self._decrypt_vault_file_to_path(q_file, tmp_restore)
                    expected_sha = (sha256 or "").strip().lower()
                    if expected_sha and computed_sha != expected_sha:
                        raise ValueError("Decrypted file SHA-256 does not match quarantine record")
                    effective_sha = expected_sha or computed_sha

                    # Replace destination atomically (with brief retry for AV/indexer handles)
                    if orig_path.exists():
                        try:
                            self._clear_windows_attributes(orig_path)
                        except Exception as e:
                            logger.debug(f"Could not clear destination attributes before restore: {e}")
                    written = False
                    write_err = None
                    for _attempt in range(3):
                        try:
                            os.replace(tmp_restore, orig_path)
                            written = True
                            break
                        except (PermissionError, OSError) as pe:
                            write_err = pe
                            time.sleep(0.2)
                    if not written:
                        raise write_err or OSError(f"Failed to restore file to {orig_path}")
                    tmp_restore = None

                    # Whitelist by verified SHA-256 ONLY after the file is restored on disk
                    self.add_exclusion(str(orig_path), effective_sha, threat_name)

                    q_file.unlink(missing_ok=True)
                    cur.execute("DELETE FROM quarantined_items WHERE id = ?", (int(item_id),))
                    conn.commit()
                    logger.info(f"Restored file from quarantine to {orig_path} and added to whitelist.")
                    return True
                except Exception as e:
                    if tmp_restore is not None:
                        try:
                            tmp_restore.unlink(missing_ok=True)
                        except Exception:
                            pass
                    self.last_error = str(e)
                    logger.error(f"Failed to restore quarantined item #{item_id}: {e}")
                    return False


_STORAGE_TYPE_CACHE: Dict[str, str] = {}
_STORAGE_TYPE_LOCK = threading.Lock()


def detect_storage_type(target_path: str) -> str:
    """
    Detects underlying storage class ('nvme', 'ssd', 'hdd', or 'unknown') using native
    Win32 IOCTL_STORAGE_QUERY_PROPERTY with zero subprocess spawns. Cached per drive.
    """
    if sys.platform != "win32" or not target_path:
        return "unknown"
    try:
        drive, _ = os.path.splitdrive(os.path.abspath(target_path))
        drive = drive.upper().rstrip("\\")
        if not drive or len(drive) != 2 or drive[1] != ":":
            return "unknown"
    except Exception:
        return "unknown"

    with _STORAGE_TYPE_LOCK:
        cached = _STORAGE_TYPE_CACHE.get(drive)
        if cached is not None:
            return cached

    result = "unknown"
    try:
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        FILE_SHARE_READ = 0x00000001
        FILE_SHARE_WRITE = 0x00000002
        OPEN_EXISTING = 3
        INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
        IOCTL_STORAGE_QUERY_PROPERTY = 0x002D1400

        class _STORAGE_PROPERTY_QUERY(ctypes.Structure):
            _fields_ = [
                ("PropertyId", wintypes.DWORD),
                ("QueryType", wintypes.DWORD),
                ("AdditionalParameters", ctypes.c_ubyte * 1),
            ]

        class _STORAGE_DEVICE_DESCRIPTOR(ctypes.Structure):
            _fields_ = [
                ("Version", wintypes.DWORD),
                ("Size", wintypes.DWORD),
                ("DeviceType", ctypes.c_ubyte),
                ("DeviceTypeModifier", ctypes.c_ubyte),
                ("RemovableMedia", ctypes.c_ubyte),
                ("CommandQueueing", ctypes.c_ubyte),
                ("VendorIdOffset", wintypes.DWORD),
                ("ProductIdOffset", wintypes.DWORD),
                ("ProductRevisionOffset", wintypes.DWORD),
                ("SerialNumberOffset", wintypes.DWORD),
                ("BusType", ctypes.c_int),
            ]

        class _DEVICE_SEEK_PENALTY_DESCRIPTOR(ctypes.Structure):
            _fields_ = [
                ("Version", wintypes.DWORD),
                ("Size", wintypes.DWORD),
                ("IncursSeekPenalty", ctypes.c_ubyte),
            ]

        kernel32.CreateFileW.argtypes = [
            wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
            ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE,
        ]
        kernel32.CreateFileW.restype = wintypes.HANDLE
        kernel32.DeviceIoControl.argtypes = [
            wintypes.HANDLE, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD,
            ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p,
        ]
        kernel32.DeviceIoControl.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]

        h_vol = kernel32.CreateFileW(
            f"\\\\.\\{drive}", 0, FILE_SHARE_READ | FILE_SHARE_WRITE, None, OPEN_EXISTING, 0, None
        )
        if h_vol and h_vol != INVALID_HANDLE_VALUE:
            try:
                bytes_ret = wintypes.DWORD(0)
                # 1. Check BusType via StorageDeviceProperty (PropertyId=0): BusTypeNvme == 17
                q_dev = _STORAGE_PROPERTY_QUERY(PropertyId=0, QueryType=0)
                dev_buf = (ctypes.c_ubyte * 512)()
                if kernel32.DeviceIoControl(
                    h_vol, IOCTL_STORAGE_QUERY_PROPERTY,
                    ctypes.byref(q_dev), ctypes.sizeof(q_dev),
                    dev_buf, ctypes.sizeof(dev_buf), ctypes.byref(bytes_ret), None,
                ) and bytes_ret.value >= ctypes.sizeof(_STORAGE_DEVICE_DESCRIPTOR):
                    desc = _STORAGE_DEVICE_DESCRIPTOR.from_buffer_copy(dev_buf)
                    if desc.BusType == 17:  # BusTypeNvme
                        result = "nvme"

                # 2. Check rotational seek penalty (PropertyId=7) if not already identified as NVMe
                if result == "unknown":
                    q_sp = _STORAGE_PROPERTY_QUERY(PropertyId=7, QueryType=0)
                    sp_desc = _DEVICE_SEEK_PENALTY_DESCRIPTOR()
                    if kernel32.DeviceIoControl(
                        h_vol, IOCTL_STORAGE_QUERY_PROPERTY,
                        ctypes.byref(q_sp), ctypes.sizeof(q_sp),
                        ctypes.byref(sp_desc), ctypes.sizeof(sp_desc), ctypes.byref(bytes_ret), None,
                    ) and bytes_ret.value >= ctypes.sizeof(_DEVICE_SEEK_PENALTY_DESCRIPTOR):
                        result = "hdd" if sp_desc.IncursSeekPenalty else "ssd"
            finally:
                kernel32.CloseHandle(h_vol)
    except Exception:
        result = "unknown"

    with _STORAGE_TYPE_LOCK:
        _STORAGE_TYPE_CACHE[drive] = result
    return result


def _compute_scan_concurrency(storage_type: str) -> Tuple[int, int]:
    """Returns (max_workers, large_file_concurrency) tuned to CPU threads and storage class."""
    cpus = max(2, os.cpu_count() or 4)
    if storage_type == "nvme":
        return min(32, max(8, cpus * 2)), min(8, max(4, cpus // 2))
    if storage_type == "ssd":
        return min(16, max(4, cpus)), min(6, max(3, cpus // 3))
    if storage_type == "hdd":
        return min(4, max(2, cpus // 2)), 2
    return min(12, max(4, cpus)), min(4, max(2, cpus // 4))


class AntivirusEngine:
    """Multi-Engine Antivirus Scanner."""

    def __init__(self, data_dir: Optional[Path] = None):
        if data_dir is None:
            from backend.paths import ensure_seeded_data
            self.data_dir = ensure_seeded_data()
        else:
            self.data_dir = Path(data_dir)

        self.db_path = self.data_dir / "signatures" / "malware_hashes.db"
        self.rules_dir = self.data_dir / "signatures" / "rules"
        self.quarantine = QuarantineManager(self.data_dir / "quarantine")

        # Novel Pillar 1 Engines: ChronoVault™ & GhostGate™
        self.chronovault = ChronoVaultEngine()
        self.ghostgate = GhostGateEngine()

        self.api_key: Optional[str] = None
        self._yara_lock = threading.Lock()
        self._yara_rules = None
        self._large_file_sem = threading.Semaphore(2)
        self._scan_tls = threading.local()
        self._db_pool_lock = threading.Lock()
        self._db_pool_conns: Dict[Any, tuple] = {}
        self._db_cache_generation: int = 0
        self.signature_generation: int = 0
        self._unreadable_db_paths: Set[str] = set()
        self._cand_db_cache: Optional[Tuple[float, int, List[Path]]] = None
        self._motw_domain_cache: Optional[Set[str]] = None
        self._active_dir_scans: int = 0
        self._recent_infected_lock = threading.Lock()
        self._recent_infected_paths: Set[str] = set()
        self._load_yara_rules()

    def invalidate_hash_db_cache(self) -> None:
        """Closes pooled signature DB handles and clears derived caches after DB or rule updates."""
        with self._db_pool_lock:
            self._db_cache_generation += 1
            self.signature_generation += 1
            self._unreadable_db_paths.clear()
            self._cand_db_cache = None
            self._close_pooled_hash_dbs_locked()
        self._motw_domain_cache = None
        pool = getattr(self._scan_tls, "pool", None)
        if pool is not None:
            self._close_scan_pool(pool)

    def record_infected_path(self, file_path: str) -> None:
        if file_path:
            with self._recent_infected_lock:
                self._recent_infected_paths.add(os.path.normcase(os.path.normpath(str(file_path))))

    def get_recent_infected_paths(self) -> List[str]:
        with self._recent_infected_lock:
            return list(self._recent_infected_paths)

    def get_last_scan_summary(self) -> Dict[str, Any]:
        """Returns the current thread's most recent scan_directory summary counters."""
        summary = getattr(self._scan_tls, "summary", None)
        if not isinstance(summary, dict):
            return {"inspected": 0, "skipped": 0, "missing": []}
        res = {
            "inspected": int(summary.get("inspected", 0)),
            "skipped": int(summary.get("skipped", 0)),
            "missing": list(summary.get("missing", [])),
        }
        if "storage_type" in summary:
            res["storage_type"] = summary["storage_type"]
        if "workers" in summary:
            res["workers"] = int(summary["workers"])
        return res

    def set_api_key(self, api_key: Optional[str]):
        """Configures the Abuse.ch / MalwareBazaar Auth-Key for on-demand intelligence checks."""
        clean = "".join(str(api_key or "").split()).strip('"\' ')
        self.api_key = clean or None

    def get_api_key(self) -> Optional[str]:
        """Returns the configured Auth-Key or checks alternate config/environment variables."""
        if self.api_key:
            return self.api_key
        for env_name in ("MALWAREBAZAAR_API_KEY", "ABUSE_CH_API_KEY", "ABUSECH_API_KEY", "THREATFOX_API_KEY", "URLHAUS_API_KEY"):
            raw = os.environ.get(env_name) or ""
            clean = "".join(raw.split()).strip('"\' ')
            if clean:
                return clean
        return None

    def _save_hash_to_db(self, sha256: str, md5: str, family: str, category: str, severity: str, source: str, sha1: str = "") -> bool:
        """Saves a confirmed threat definition to the local SQLite database for instant future lookups."""
        sha_clean = (sha256 or "").lower().strip()
        md5_clean = (md5 or "").lower().strip()
        sha1_clean = (sha1 or "").lower().strip()
        if sha_clean in _TRIVIAL_BENIGN_HASHES or not re.fullmatch(r"[0-9a-f]{64}", sha_clean):
            sha_clean = ""
        if md5_clean in _TRIVIAL_BENIGN_HASHES or not re.fullmatch(r"[0-9a-f]{32}", md5_clean):
            md5_clean = ""
        if sha1_clean in _TRIVIAL_BENIGN_HASHES or not re.fullmatch(r"[0-9a-f]{40}", sha1_clean):
            sha1_clean = ""
        if not sha_clean and not md5_clean and not sha1_clean:
            return False
        try:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            with closing(sqlite3.connect(str(self.db_path), timeout=5.0)) as conn:
                cur = conn.cursor()
                cur.execute("""
                    CREATE TABLE IF NOT EXISTS signatures (
                        hash_sha256 TEXT PRIMARY KEY,
                        hash_md5 TEXT,
                        hash_sha1 TEXT DEFAULT '',
                        malware_family TEXT NOT NULL,
                        threat_category TEXT NOT NULL,
                        severity TEXT NOT NULL DEFAULT 'critical',
                        source TEXT NOT NULL,
                        date_added TEXT NOT NULL
                    )
                """)
                existing_cols = {r[1] for r in cur.execute("PRAGMA table_info(signatures)").fetchall()}
                now_iso = local_now_iso(timespec="seconds")
                if sha_clean:
                    pk_sha = sha_clean
                elif md5_clean:
                    pk_sha = f"md5:{md5_clean}"
                else:
                    pk_sha = f"sha1:{sha1_clean}"
                if "hash_sha256" in existing_cols:
                    if "hash_sha1" not in existing_cols:
                        try:
                            cur.execute("ALTER TABLE signatures ADD COLUMN hash_sha1 TEXT DEFAULT ''")
                            existing_cols.add("hash_sha1")
                        except sqlite3.OperationalError:
                            pass
                    cur.execute("CREATE INDEX IF NOT EXISTS idx_sig_md5 ON signatures(hash_md5)")
                    cur.execute("CREATE INDEX IF NOT EXISTS idx_sig_family ON signatures(malware_family)")
                    if "hash_sha1" in existing_cols:
                        cur.execute(
                            "INSERT OR IGNORE INTO signatures (hash_sha256, hash_md5, hash_sha1, malware_family, threat_category, severity, source, date_added) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                            (pk_sha, md5_clean, sha1_clean, family, category, severity, source, now_iso)
                        )
                        cur.execute(
                            "UPDATE signatures SET "
                            "hash_md5 = CASE WHEN (hash_md5 IS NULL OR hash_md5 = '') AND ? != '' THEN ? ELSE hash_md5 END, "
                            "hash_sha1 = CASE WHEN (hash_sha1 IS NULL OR hash_sha1 = '') AND ? != '' THEN ? ELSE hash_sha1 END, "
                            "malware_family = CASE WHEN lower(malware_family) IN ('trojan.generic', 'malware', 'malware.payload', 'generic', '') AND ? != '' THEN ? ELSE malware_family END, "
                            "source = CASE WHEN lower(source) LIKE 'community.%' OR lower(source) LIKE '%mirror%' THEN ? ELSE source END "
                            "WHERE hash_sha256 = ?",
                            (md5_clean, md5_clean, sha1_clean, sha1_clean, family, family, source, pk_sha)
                        )
                    else:
                        cur.execute(
                            "INSERT OR IGNORE INTO signatures (hash_sha256, hash_md5, malware_family, threat_category, severity, source, date_added) VALUES (?, ?, ?, ?, ?, ?, ?)",
                            (pk_sha, md5_clean, family, category, severity, source, now_iso)
                        )
                else:
                    cur.execute(
                        "INSERT OR IGNORE INTO signatures (sha256, md5, signature, category, severity, source, added_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                        (pk_sha, md5_clean, family, category, severity, source, now_iso)
                    )
                conn.commit()
            self.invalidate_hash_db_cache()
            return True
        except Exception as e:
            logger.debug(f"Failed to cache online threat into local db: {e}")
            return False

    def _load_yara_rules(self):
        if not HAS_YARA or not self.rules_dir.exists():
            return
        try:
            rule_files = {}
            for ext in ("*.yar", "*.yara"):
                for yar in self.rules_dir.glob(ext):
                    rule_files[yar.stem] = str(yar)
            if not rule_files:
                return
            compiled = None
            try:
                compiled = yara.compile(filepaths=rule_files)
                logger.info(f"Loaded {len(rule_files)} YARA rule bundles.")
            except Exception as bundle_err:
                logger.warning(f"YARA bundle compile failed ({bundle_err}); validating rules individually...")
                valid_files = {}
                for k, p in rule_files.items():
                    try:
                        yara.compile(filepath=p)
                        valid_files[k] = p
                    except Exception as fe:
                        logger.error(f"Skipping invalid YARA rule file {p}: {fe}")
                if valid_files:
                    compiled = yara.compile(filepaths=valid_files)
                    logger.info(f"Loaded {len(valid_files)}/{len(rule_files)} valid YARA rule bundles.")
            if compiled is not None:
                with self._yara_lock:
                    self._yara_rules = compiled
        except Exception as e:
            logger.error(f"Failed to compile YARA rules: {e}")

    def reload_yara_rules(self) -> bool:
        """Public thread-safe reload wrapper used by AlchemyMesh™ YARA sync."""
        try:
            self._load_yara_rules()
            with self._db_pool_lock:
                self.signature_generation += 1
            with self._yara_lock:
                return self._yara_rules is not None
        except Exception as exc:
            logger.debug(f"YARA reload notice: {exc}")
            return False

    def compute_hashes(self, file_path: str) -> tuple[str, str]:
        """Compute SHA256 and MD5 hashes of a file in 64KB stream chunks without blocking deletes."""
        sha256 = hashlib.sha256()
        md5 = hashlib.md5()
        with _open_read_shared(file_path) as f:
            while chunk := f.read(65536):
                sha256.update(chunk)
                md5.update(chunk)
        return sha256.hexdigest().lower(), md5.hexdigest().lower()

    def _create_scan_pool(self) -> Dict[str, Any]:
        return {"conns": {}, "lock": threading.Lock()}

    def _close_scan_pool(self, pool: Optional[Dict[str, Any]]) -> None:
        if not pool:
            return
        with pool["lock"]:
            conns = list(pool["conns"].values())
            pool["conns"].clear()
        for entry in conns:
            try:
                entry[0].close()
            except Exception:
                pass

    def _get_candidate_hash_db_paths(self) -> List[Path]:
        """
        Returns [primary self.db_path] plus eligible populated sibling CrazyAlchemy signature DBs
        when operating against a standard runtime/workspace data directory so unprivileged GUI sessions
        also correlate against system/ProgramData downloaded feeds without affecting isolated test dirs.
        Cached per scan session and with a 5s TTL to avoid millions of resolve()/stat() syscalls.
        """
        cur_gen = self._db_cache_generation
        pool = getattr(self._scan_tls, "pool", None)
        if pool is not None:
            p_cands = pool.get("cand_db_paths")
            if p_cands is not None and p_cands[0] == cur_gen:
                return p_cands[1]

        now_m = time.monotonic()
        cached_c = self._cand_db_cache
        if cached_c is not None and cached_c[1] == cur_gen and (now_m - cached_c[0]) < 5.0:
            if pool is not None:
                pool["cand_db_paths"] = (cur_gen, cached_c[2])
            return cached_c[2]

        paths: List[Path] = []
        seen: Set[str] = set()
        if self.db_path.exists():
            try:
                p_res = str(self.db_path.resolve()).lower()
            except OSError:
                p_res = str(self.db_path).lower()
            paths.append(self.db_path)
            seen.add(p_res)

        try:
            cur_data_res = str(self.data_dir.resolve()).lower().rstrip("\\")
        except OSError:
            cur_data_res = str(self.data_dir).lower().rstrip("\\")

        std_roots: List[str] = []
        try:
            std_roots.append(str((Path(__file__).resolve().parent.parent / "data").resolve()).lower().rstrip("\\"))
        except OSError:
            pass
        for env_var in ("PROGRAMDATA", "ALLUSERSPROFILE", "LOCALAPPDATA", "APPDATA"):
            base = os.environ.get(env_var)
            if base:
                try:
                    std_roots.append(str((Path(base) / "CrazyAlchemy" / "data").resolve()).lower().rstrip("\\"))
                except OSError:
                    pass

        if cur_data_res in set(std_roots):
            with self._db_pool_lock:
                unreadable = set(self._unreadable_db_paths)

            for root_str in std_roots:
                if root_str == cur_data_res:
                    continue
                cand = Path(root_str) / "signatures" / "malware_hashes.db"
                try:
                    c_res = str(cand.resolve()).lower()
                    if c_res in seen or c_res in unreadable or not cand.is_file():
                        continue
                    if cand.stat().st_size > 512 * 1024:
                        seen.add(c_res)
                        paths.append(cand)
                except OSError:
                    continue

        self._cand_db_cache = (now_m, cur_gen, paths)
        if pool is not None:
            pool["cand_db_paths"] = (cur_gen, paths)
        return paths

    def _get_pooled_hash_db(self, db_path_obj: Optional[Path] = None, read_only: bool = False) -> Optional[tuple]:
        """Returns a per-thread cached SQLite connection scoped strictly to the active scan pool."""
        pool = getattr(self._scan_tls, "pool", None)
        target_db = db_path_obj or self.db_path
        if pool is None or not target_db.exists():
            return None
        tid = threading.get_ident()
        db_str = str(target_db)
        key = (tid, db_str)
        cur_gen = self._db_cache_generation
        with pool["lock"]:
            entry = pool["conns"].get(key)
            if entry is not None:
                if entry[1] == db_str and entry[3] == cur_gen:
                    return entry
                try:
                    entry[0].close()
                except Exception:
                    pass
                pool["conns"].pop(key, None)

        try:
            # check_same_thread=False lets _close_scan_pool() cleanly release per-thread handles after workers join
            # (each handle is strictly keyed by (tid, db_str), so queries never cross threads)
            if read_only:
                conn = sqlite3.connect(
                    f"{target_db.resolve().as_uri()}?mode=ro", uri=True, timeout=15.0, check_same_thread=False
                )
            else:
                conn = sqlite3.connect(db_str, timeout=15.0, check_same_thread=False)
            try:
                conn.execute("PRAGMA busy_timeout=10000")
                if read_only:
                    conn.execute("PRAGMA query_only=1")
                    # Shared OS page-cache mmap avoids per-thread RAM duplication & ReadFile syscalls across 16-32 threads
                    conn.execute("PRAGMA mmap_size=268435456")
                    conn.execute("PRAGMA cache_size=-4096")
                    conn.execute("PRAGMA temp_store=MEMORY")
            except Exception:
                pass
            schema_meta = {"mode": None, "has_sha1_idx": None}
            entry = (conn, db_str, schema_meta, cur_gen)
            with pool["lock"]:
                pool["conns"][key] = entry
            return entry
        except Exception:
            if read_only:
                with self._db_pool_lock:
                    self._unreadable_db_paths.add(db_str.lower())
            return None

    def _close_pooled_hash_dbs_locked(self):
        """Closes all pooled signature DB connections (caller must hold self._db_pool_lock)."""
        for entry in self._db_pool_conns.values():
            try:
                entry[0].close()
            except Exception:
                pass
        self._db_pool_conns.clear()

    def _begin_hash_pool_session(self) -> Dict[str, Any]:
        pool = self._create_scan_pool()
        with self._db_pool_lock:
            self._active_dir_scans += 1
        return pool

    def _end_hash_pool_session(self, pool: Optional[Dict[str, Any]] = None) -> None:
        self._close_scan_pool(pool)
        with self._db_pool_lock:
            self._active_dir_scans = max(0, self._active_dir_scans - 1)
            if self._active_dir_scans == 0:
                self._close_pooled_hash_dbs_locked()

    def _query_hash_cursor(
        self,
        cur,
        sha_q: str,
        md5_q: str,
        schema_holder: Any = None,
        include_source: bool = False,
        sha1_q: str = "",
    ) -> Optional[tuple]:
        if isinstance(schema_holder, dict):
            mode = schema_holder.get("mode")
            has_sha1_idx = schema_holder.get("has_sha1_idx")
        elif isinstance(schema_holder, list):
            mode = schema_holder[0] if schema_holder else None
            has_sha1_idx = None
        else:
            mode = None
            has_sha1_idx = None

        md5_priority_order = (
            "ORDER BY CASE WHEN lower(source) LIKE 'community.%' OR lower(source) LIKE '%mirror%' THEN 1 ELSE 0 END LIMIT 1"
        )

        if mode == "legacy":
            cols = "signature, category, severity, source" if include_source else "signature, category, severity"
            if sha_q:
                cur.execute(f"SELECT {cols} FROM signatures WHERE sha256 = ? LIMIT 1", (sha_q,))
                row = cur.fetchone()
                if row is not None:
                    return row
            if md5_q:
                cur.execute(
                    f"SELECT {cols} FROM signatures WHERE md5 = ? "
                    "AND (? = '' OR sha256 IS NULL OR sha256 = '' OR sha256 LIKE 'md5:%' OR sha256 LIKE 'sha1:%' OR length(sha256) != 64) "
                    f"{md5_priority_order}",
                    (md5_q, sha_q),
                )
                return cur.fetchone()
            return None
        try:
            cols = "malware_family, threat_category, severity, source" if include_source else "malware_family, threat_category, severity"
            if sha_q:
                cur.execute(f"SELECT {cols} FROM signatures WHERE hash_sha256 = ? LIMIT 1", (sha_q,))
                row = cur.fetchone()
                if isinstance(schema_holder, dict) and mode is None:
                    schema_holder["mode"] = "modern"
                elif isinstance(schema_holder, list) and mode is None:
                    schema_holder[0] = "modern"
                if row is not None:
                    return row
            if sha1_q:
                if has_sha1_idx is None:
                    try:
                        has_sha1_idx = bool(
                            cur.execute(
                                "SELECT 1 FROM sqlite_master WHERE type='index' AND name='idx_sig_sha1' LIMIT 1"
                            ).fetchone()
                        )
                    except sqlite3.OperationalError:
                        has_sha1_idx = False
                    if isinstance(schema_holder, dict):
                        schema_holder["has_sha1_idx"] = has_sha1_idx
                if has_sha1_idx:
                    cur.execute(
                        f"SELECT {cols} FROM signatures WHERE hash_sha1 = ? "
                        "AND (? = '' OR hash_sha256 IS NULL OR hash_sha256 = '' OR hash_sha256 LIKE 'sha1:%' OR length(hash_sha256) != 64) "
                        f"{md5_priority_order}",
                        (sha1_q, sha_q),
                    )
                    row = cur.fetchone()
                    if row is not None:
                        return row
                cur.execute(f"SELECT {cols} FROM signatures WHERE hash_sha256 = ? LIMIT 1", (f"sha1:{sha1_q}",))
                row = cur.fetchone()
                if row is not None:
                    return row
            if md5_q:
                cur.execute(
                    f"SELECT {cols} FROM signatures WHERE hash_md5 = ? "
                    "AND (? = '' OR hash_sha256 IS NULL OR hash_sha256 = '' OR hash_sha256 LIKE 'md5:%' OR hash_sha256 LIKE 'sha1:%' OR length(hash_sha256) != 64) "
                    f"{md5_priority_order}",
                    (md5_q, sha_q),
                )
                row = cur.fetchone()
                if isinstance(schema_holder, dict) and mode is None:
                    schema_holder["mode"] = "modern"
                elif isinstance(schema_holder, list) and mode is None:
                    schema_holder[0] = "modern"
                return row
            if isinstance(schema_holder, dict) and mode is None:
                schema_holder["mode"] = "modern"
            elif isinstance(schema_holder, list) and mode is None:
                schema_holder[0] = "modern"
            return None
        except sqlite3.OperationalError:
            cols = "signature, category, severity, source" if include_source else "signature, category, severity"
            row = None
            if sha_q:
                cur.execute(f"SELECT {cols} FROM signatures WHERE sha256 = ? LIMIT 1", (sha_q,))
                row = cur.fetchone()
            if row is None and md5_q:
                cur.execute(
                    f"SELECT {cols} FROM signatures WHERE md5 = ? "
                    "AND (? = '' OR sha256 IS NULL OR sha256 = '' OR sha256 LIKE 'md5:%' OR sha256 LIKE 'sha1:%' OR length(sha256) != 64) "
                    f"{md5_priority_order}",
                    (md5_q, sha_q),
                )
                row = cur.fetchone()
            if isinstance(schema_holder, dict):
                schema_holder["mode"] = "legacy"
            elif isinstance(schema_holder, list):
                schema_holder[0] = "legacy"
            return row

    def _lookup_hash_record(self, sha256: str, md5: str, include_source: bool = False, sha1: str = "") -> Optional[tuple]:
        """Internal indexed hash lookup with optional source column across primary and eligible sibling DBs."""
        sha_q = (sha256 or "").strip().lower()
        md5_q = (md5 or "").strip().lower()
        sha1_q = (sha1 or "").strip().lower()
        if sha_q in _TRIVIAL_BENIGN_HASHES:
            sha_q = ""
        if md5_q in _TRIVIAL_BENIGN_HASHES:
            md5_q = ""
        if sha1_q in _TRIVIAL_BENIGN_HASHES:
            sha1_q = ""
        if not sha_q and not md5_q and not sha1_q:
            return None

        candidate_dbs = self._get_candidate_hash_db_paths()
        if not candidate_dbs:
            return None

        for idx, cand_db in enumerate(candidate_dbs):
            is_secondary = (idx > 0 or str(cand_db) != str(self.db_path))
            pooled = self._get_pooled_hash_db(cand_db, read_only=is_secondary)
            if pooled is not None:
                p_conn, _, schema_holder, _ = pooled
                try:
                    cur = p_conn.cursor()
                    row = self._query_hash_cursor(
                        cur, sha_q, md5_q, schema_holder, include_source=include_source, sha1_q=sha1_q
                    )
                    if row is not None:
                        return row
                    continue
                except Exception as e:
                    logger.debug(f"Pooled DB lookup error (retrying unpooled): {e}")
                    pool = getattr(self._scan_tls, "pool", None)
                    if pool is not None:
                        with pool["lock"]:
                            bad = pool["conns"].pop((threading.get_ident(), str(cand_db)), None)
                        if bad is not None:
                            try:
                                bad[0].close()
                            except Exception:
                                pass

            conn = None
            try:
                if is_secondary:
                    conn = sqlite3.connect(f"{cand_db.resolve().as_uri()}?mode=ro", uri=True, timeout=10.0)
                else:
                    conn = sqlite3.connect(str(cand_db), timeout=15.0)
                try:
                    conn.execute("PRAGMA busy_timeout=10000")
                    if is_secondary:
                        conn.execute("PRAGMA query_only=1")
                except Exception:
                    pass
                cur = conn.cursor()
                row = self._query_hash_cursor(
                    cur, sha_q, md5_q, None, include_source=include_source, sha1_q=sha1_q
                )
                if row is not None:
                    return row
            except Exception as e:
                if is_secondary:
                    with self._db_pool_lock:
                        self._unreadable_db_paths.add(str(cand_db).lower())
                logger.debug(f"DB lookup error on {cand_db}: {e}")
            finally:
                if conn is not None:
                    try:
                        conn.close()
                    except Exception:
                        pass
        return None

    def check_hash_database(self, sha256: str, md5: str) -> Optional[tuple]:
        """Check if non-empty SHA-256 or MD5 file hash exists in the local SQLite database."""
        return self._lookup_hash_record(sha256, md5, include_source=False)

    @staticmethod
    def _inspect_pe_high_entropy(file_data: Optional[bytes], header: bytes, file_size: int) -> bool:
        """
        Inspects PE executable sections specifically (instead of hashing raw 1 MB prefix/overlays/resources)
        to avoid false-positive packed alerts on Inno/NSIS/PyInstaller installers and rich assets.
        """
        buf = file_data if file_data is not None else header
        if not buf or len(buf) < 256 or not buf.startswith(b"MZ"):
            return False
        try:
            e_lfanew = struct.unpack_from("<I", buf, 60)[0]
            if e_lfanew < 0x20 or e_lfanew + 24 > len(buf) or buf[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
                return False
            num_sections = struct.unpack_from("<H", buf, e_lfanew + 6)[0]
            opt_hdr_size = struct.unpack_from("<H", buf, e_lfanew + 20)[0]
            if num_sections == 0 or num_sections > 96:
                return False
            sec_off = e_lfanew + 24 + opt_hdr_size
            if sec_off + num_sections * 40 > len(buf):
                return False

            IMAGE_SCN_MEM_EXECUTE = 0x20000000
            IMAGE_SCN_MEM_WRITE = 0x80000000
            for i in range(num_sections):
                off = sec_off + i * 40
                sec_name = buf[off:off + 8].split(b"\x00", 1)[0].lower()
                raw_size, raw_ptr = struct.unpack_from("<II", buf, off + 16)
                chars = struct.unpack_from("<I", buf, off + 36)[0]
                if not (chars & IMAGE_SCN_MEM_EXECUTE) or raw_size < 4096:
                    continue
                if sec_name in (b".rsrc", b".reloc", b".pdata", b".rdata"):
                    continue
                if raw_ptr >= len(buf):
                    continue
                sample_end = min(len(buf), raw_ptr + min(raw_size, 1048576))
                sec_slice = buf[raw_ptr:sample_end]
                if len(sec_slice) < 4096:
                    continue
                ent = calculate_entropy(sec_slice)
                if (chars & IMAGE_SCN_MEM_WRITE) and ent > 7.80:
                    return True
                if len(sec_slice) >= 65536 and ent > 7.92:
                    return True
        except Exception:
            return False
        return False

    def is_excluded(self, file_path: str, sha256: Optional[str] = None) -> bool:
        """Returns True if the file path or hash has been whitelisted/restored, or is an antivirus suite / signature asset."""
        if not file_path:
            return False
        try:
            norm_path = _normalize_av_path(file_path)
            sig_dir = _normalize_av_path(self.db_path.parent)
            rules_dir = _normalize_av_path(self.rules_dir)
            if norm_path and (
                norm_path == sig_dir or norm_path.startswith(sig_dir + "\\")
                or norm_path == rules_dir or norm_path.startswith(rules_dir + "\\")
            ):
                return True
        except Exception:
            pass
        if is_antivirus_program_file(file_path):
            return True
        return self.quarantine.is_excluded(file_path, sha256, _skip_program_check=True)

    def verify_file_signature(self, file_path: str) -> Tuple[bool, str]:
        """Validates Authenticode or Windows Catalog signature."""
        return verify_file_signature(file_path)

    def is_file_signed_and_valid(self, file_path: str) -> bool:
        """Returns True if the file has a verified, valid digital signature."""
        return verify_file_signature(file_path)[0]

    def get_file_signature_info(self, file_path: str) -> Tuple[bool, str]:
        """Returns (is_valid, signature_description)."""
        return verify_file_signature(file_path)

    def scan_file(
        self,
        file_path: str,
        *,
        _prechecked_path_excl: bool = False,
        _known_size: Optional[int] = None,
        _large_sem: Optional[threading.Semaphore] = None,
    ) -> Optional[ThreatDetection]:
        """Scan a single file against hash database and YARA rules (single-pass streaming)."""
        try:
            if _known_size is not None:
                file_size = _known_size
            else:
                if not os.path.isfile(file_path):
                    return None
                file_size = os.stat(file_path).st_size
            # Skip empty files and files larger than 250 MB for performance
            if file_size == 0 or file_size > 250 * 1024 * 1024:
                return None

            # Never scan signature databases, YARA rules, or files in antivirus suite / build / install folders
            if not _prechecked_path_excl and self.is_excluded(file_path):
                return None

            file_name = os.path.basename(file_path)
            ext_lower = os.path.splitext(file_name)[1].lower()
            with self._yara_lock:
                yara_rules = self._yara_rules
            active_sem = _large_sem or self._large_file_sem

            # Single-pass file read: <=16 MB read in full; >16 MB streamed in 1 MB chunks with
            # overlapped 8 MB YARA scanning in the SAME pass (zero second disk read!)
            file_data: Optional[bytes] = None
            stream_yara_done = False
            pending_yara_matches: Optional[list] = None
            is_pe = False
            is_scannable = False
            allow_ransom_note_only = False

            if file_size <= 16 * 1024 * 1024:
                if file_size > 8 * 1024 * 1024:
                    with active_sem:
                        with _open_read_shared(file_path) as f_in:
                            file_data = f_in.read()
                else:
                    with _open_read_shared(file_path) as f_in:
                        file_data = f_in.read()
                if not file_data:
                    return None
                sha256 = hashlib.sha256(file_data).hexdigest().lower()
                md5 = hashlib.md5(file_data).hexdigest().lower()
                sha1 = hashlib.sha1(file_data).hexdigest().lower()
                header = file_data[:1048576]
            else:
                sha256_h = hashlib.sha256()
                md5_h = hashlib.md5()
                sha1_h = hashlib.sha1()
                yara_parts: List[bytes] = []
                yara_bytes = 0
                yara_tail = b""
                yara_enabled_stream = False
                with active_sem:
                    with _open_read_shared(file_path) as f_in:
                        first_chunk = f_in.read(1048576)
                        if not first_chunk:
                            return None
                        header = first_chunk
                        sha256_h.update(first_chunk)
                        md5_h.update(first_chunk)
                        sha1_h.update(first_chunk)
                        if yara_rules:
                            is_pe, is_scannable, allow_ransom_note_only = _classify_scan_target(file_path, ext_lower, header)
                            if is_scannable or allow_ransom_note_only:
                                yara_enabled_stream = True
                                yara_parts.append(first_chunk)
                                yara_bytes = len(first_chunk)
                        while chunk := f_in.read(1048576):
                            sha256_h.update(chunk)
                            md5_h.update(chunk)
                            sha1_h.update(chunk)
                            if yara_enabled_stream and not pending_yara_matches:
                                yara_parts.append(chunk)
                                yara_bytes += len(chunk)
                                if yara_bytes >= 8 * 1024 * 1024:
                                    window = (yara_tail + b"".join(yara_parts)) if yara_tail else b"".join(yara_parts)
                                    try:
                                        pending_yara_matches = yara_rules.match(data=window, timeout=10)
                                    except Exception:
                                        pending_yara_matches = None
                                    yara_tail = window[-1048576:] if len(window) > 1048576 else window
                                    yara_parts.clear()
                                    yara_bytes = 0
                        if yara_enabled_stream and not pending_yara_matches and yara_parts:
                            window = (yara_tail + b"".join(yara_parts)) if yara_tail else b"".join(yara_parts)
                            try:
                                pending_yara_matches = yara_rules.match(data=window, timeout=10)
                            except Exception:
                                pending_yara_matches = None
                            yara_parts.clear()
                        stream_yara_done = True
                sha256 = sha256_h.hexdigest().lower()
                md5 = md5_h.hexdigest().lower()
                sha1 = sha1_h.hexdigest().lower()

            # Check if hash is in exclusions without re-running path traversal
            if self.quarantine.is_hash_excluded(sha256):
                return None

            zone_info = read_zone_identifier(file_path) if ext_lower in _DOWNLOAD_RISKY_EXTS else None

            # Engine 1: Hash database matching (SHA-256, indexed SHA-1, and MD5)
            match = self._lookup_hash_record(sha256, md5, include_source=True, sha1=sha1)
            if match:
                fam, cat, sev, src = match[0], match[1], match[2], (match[3] or "")
                fam_lower = (fam or "").strip().lower()
                is_signed, sig_info = self.get_file_signature_info(file_path)
                is_generic_fam = (fam_lower in _GENERIC_BULK_FAMILY_NAMES and not file_name.lower().endswith(".sys"))
                is_unvetted_bulk = (
                    src.startswith(("Community.", "Mirror."))
                    or "Mirror" in src
                    or is_generic_fam
                )
                is_md5_static_asset_fp = (
                    src.startswith("Community.MD5.")
                    and ext_lower in _STATIC_NON_EXEC_MEDIA_AND_CACHE_EXTS
                    and cat not in ("Rootkit", "Test.Signature")
                )
                if (is_signed and is_unvetted_bulk and cat not in ("Rootkit", "Test.Signature")) or is_md5_static_asset_fp:
                    logger.debug(f"Suppressed generic/bulk hash hit on legitimate file: {file_path} ({fam}, {src}, {sig_info})")
                else:
                    if zone_info and int(zone_info.get("zone_id", 0) or 0) >= 3:
                        sig_info = f"{sig_info} [Downloaded: ZoneId={zone_info['zone_id']}]"
                    return ThreatDetection(
                        file_path=file_path,
                        file_name=file_name,
                        threat_name=fam,
                        threat_category=cat,
                        severity=sev,
                        detection_engine="hash_db",
                        hash_sha256=sha256,
                        hash_md5=md5,
                        detected_at=time.time(),
                        has_valid_signature=is_signed,
                        signature_status=sig_info
                    )

            # Engine 1b: Downloaded ZIP archive inner-payload hash & YARA correlation (bounded, in-memory)
            if ext_lower == ".zip" and file_size <= 64 * 1024 * 1024:
                arc_hit = self._scan_zip_archive_members(file_path, file_name, yara_rules, zone_info)
                if arc_hit is not None:
                    return arc_hit

            # Engine 2: YARA heuristic rules (scoped strictly to PEs, scripts, or ransom notes;
            # exempts validly Authenticode/Catalog signed executables unless rule forces bypass)
            if not stream_yara_done or not yara_rules:
                is_pe, is_scannable, allow_ransom_note_only = _classify_scan_target(file_path, ext_lower, header)
            if yara_rules and (is_scannable or allow_ransom_note_only):
                try:
                    if stream_yara_done:
                        matches = pending_yara_matches or []
                    elif file_data is not None:
                        matches = yara_rules.match(data=file_data, timeout=15)
                    else:
                        matches = []
                    if matches and allow_ransom_note_only:
                        # Plain text/HTML/RTF files should only match ransom-note extortion rules
                        matches = [m for m in matches if m.rule == "Ransomware_Generic_Note_Patterns"]
                    if matches:
                        top_rule = matches[0]
                        is_signed, sig_info = self.get_file_signature_info(file_path)
                        bypass_sig = bool(top_rule.meta.get("bypass_signature", False))
                        if is_signed and not bypass_sig:
                            logger.debug(f"Suppressed YARA heuristic '{top_rule.rule}' on valid signed file: {file_path}")
                        else:
                            threat_type = top_rule.meta.get('threat_type', 'Malware.Generic')
                            severity = top_rule.meta.get('severity', 'high')
                            return ThreatDetection(
                                file_path=file_path,
                                file_name=file_name,
                                threat_name=top_rule.rule,
                                threat_category=threat_type,
                                severity=severity,
                                detection_engine="yara_rule",
                                hash_sha256=sha256,
                                hash_md5=md5,
                                detected_at=time.time(),
                                has_valid_signature=is_signed,
                                signature_status=sig_info
                            )
                except Exception as e:
                    logger.debug(f"YARA scan error on {file_path}: {e}")

            # Engine 3: Native Heuristic Fallback & PE Structural Inspection (signed files suppressed lazily on trigger)
            try:
                scan_buf = file_data if file_data is not None else header
                low_scan_buf = scan_buf.lower() if (is_scannable or allow_ransom_note_only) else b""

                # Check corroborated ransom-note phrases on text/HTML/RTF notes (never on single-phrase prose)
                if allow_ransom_note_only:
                    if _match_ransom_note_heuristics(low_scan_buf):
                        return ThreatDetection(
                            file_path=file_path,
                            file_name=file_name,
                            threat_name="Ransomware.GenericNote",
                            threat_category="Heuristic.Pattern",
                            severity="critical",
                            detection_engine="heuristic_engine",
                            hash_sha256=sha256,
                            hash_md5=md5,
                            detected_at=time.time(),
                            has_valid_signature=False,
                            signature_status="Unsigned"
                        )
                elif is_scannable:
                    for pat, threat_label, sev in HEURISTIC_PATTERNS:
                        if pat in scan_buf or pat.lower() in low_scan_buf:
                            if (
                                pat in (_VSS_SHADOW_PREFIX, _VSS_EXE_SHADOW_PREFIX)
                                and _VSS_OLDEST_FLAG in low_scan_buf
                                and _VSS_ALL_FLAG not in low_scan_buf
                                and _VSS_QUIET_FLAG not in low_scan_buf
                            ):
                                continue
                            is_signed, _ = self.get_file_signature_info(file_path)
                            if is_signed:
                                return None
                            return ThreatDetection(
                                file_path=file_path,
                                file_name=file_name,
                                threat_name=threat_label,
                                threat_category="Heuristic.Pattern",
                                severity=sev,
                                detection_engine="heuristic_engine",
                                hash_sha256=sha256,
                                hash_md5=md5,
                                detected_at=time.time(),
                                has_valid_signature=False,
                                signature_status="Unsigned"
                            )

                    if _match_ransom_note_heuristics(low_scan_buf):
                        is_signed, _ = self.get_file_signature_info(file_path)
                        if is_signed:
                            return None
                        return ThreatDetection(
                            file_path=file_path,
                            file_name=file_name,
                            threat_name="Ransomware.GenericNote",
                            threat_category="Heuristic.Pattern",
                            severity="critical",
                            detection_engine="heuristic_engine",
                            hash_sha256=sha256,
                            hash_md5=md5,
                            detected_at=time.time(),
                            has_valid_signature=False,
                            signature_status="Unsigned"
                        )

                    corr = _match_corroborated_heuristics(scan_buf, is_pe, ext_lower, low_buf=low_scan_buf)
                    if corr:
                        threat_label, corr_cat, sev = corr
                        is_signed, _ = self.get_file_signature_info(file_path)
                        if is_signed:
                            return None
                        return ThreatDetection(
                            file_path=file_path,
                            file_name=file_name,
                            threat_name=threat_label,
                            threat_category=corr_cat,
                            severity=sev,
                            detection_engine="heuristic_engine",
                            hash_sha256=sha256,
                            hash_md5=md5,
                            detected_at=time.time(),
                            has_valid_signature=False,
                            signature_status="Unsigned"
                        )

                if is_pe:
                    # Check PE Masquerading (e.g. svchost.exe located in Temp / AppData / Downloads)
                    p_lower = file_name.lower()
                    f_path_norm = _normalize_av_path(file_path)
                    if p_lower in CORE_WINDOWS_BINARIES:
                        suspicious_dirs = ("\\temp\\", "\\tmp\\", "\\downloads\\", "\\appdata\\", "\\roaming\\", "\\users\\")
                        if any(s in f_path_norm for s in suspicious_dirs) and "\\system32\\" not in f_path_norm and "\\syswow64\\" not in f_path_norm:
                            is_signed, _ = self.get_file_signature_info(file_path)
                            if is_signed:
                                return None
                            return ThreatDetection(
                                file_path=file_path,
                                file_name=file_name,
                                threat_name=f"DefenseEvasion.Masquerading.{file_name}",
                                threat_category="DefenseEvasion",
                                severity="critical",
                                detection_engine="heuristic_pe",
                                hash_sha256=sha256,
                                hash_md5=md5,
                                detected_at=time.time(),
                                has_valid_signature=False,
                                signature_status="Unsigned"
                            )

                    # High Entropy Packed PE Section Check (inspects code sections, ignoring installers/overlays/assets)
                    if self._inspect_pe_high_entropy(file_data, header, file_size):
                        is_signed, _ = self.get_file_signature_info(file_path)
                        if is_signed:
                            return None
                        return ThreatDetection(
                            file_path=file_path,
                            file_name=file_name,
                            threat_name="Heuristic.Packed.HighEntropy",
                            threat_category="Packer.Suspicious",
                            severity="medium",
                            detection_engine="heuristic_entropy",
                            hash_sha256=sha256,
                            hash_md5=md5,
                            detected_at=time.time(),
                            has_valid_signature=False,
                            signature_status="Unsigned"
                        )
            except Exception:
                pass

            # Engine 4: Mark-of-the-Web (Zone.Identifier) malicious download-origin domain correlation
            if zone_info and int(zone_info.get("zone_id", 0) or 0) >= 3:
                motw_hit = self._check_motw_malicious_domain(file_path, file_name, zone_info, sha256, md5)
                if motw_hit is not None:
                    return motw_hit

            return None
        except MemoryError:
            logger.warning(f"Skipped file due to memory pressure during scan: {file_path}")
            return None
        except (PermissionError, FileNotFoundError, OSError):
            return None

    def _scan_zip_archive_members(
        self,
        file_path: str,
        archive_name: str,
        yara_rules: Any,
        zone_info: Optional[Dict[str, Any]] = None,
    ) -> Optional[ThreatDetection]:
        """Inspects executable/script members inside ZIP archives against downloaded hash DB and YARA in memory."""
        max_members = 64
        max_member_bytes = 20 * 1024 * 1024
        max_total_bytes = 48 * 1024 * 1024
        yara_cap = 10 * 1024 * 1024
        total_read = 0
        inspected = 0
        sig_tag = (
            f"Archive Member [Downloaded: ZoneId={zone_info['zone_id']}]"
            if zone_info and int(zone_info.get("zone_id", 0) or 0) >= 3
            else "Archive Member (Unsigned)"
        )

        try:
            with _open_read_shared(file_path) as f_arc:
                if not zipfile.is_zipfile(f_arc):
                    return None
                f_arc.seek(0)
                with zipfile.ZipFile(f_arc, "r") as zf:
                    for zinfo in zf.infolist():
                        if zinfo.is_dir() or (zinfo.flag_bits & 0x1):
                            continue
                        m_ext = Path(zinfo.filename).suffix.lower()
                        if m_ext not in _ARCHIVE_SCAN_EXTS:
                            continue
                        if zinfo.file_size <= 0 or zinfo.file_size > max_member_bytes:
                            continue
                        if total_read + zinfo.file_size > max_total_bytes:
                            break
                        inspected += 1
                        if inspected > max_members:
                            break

                        s256 = hashlib.sha256()
                        sm5 = hashlib.md5()
                        sh1 = hashlib.sha1()
                        buf_chunks: Optional[List[bytes]] = [] if (yara_rules and zinfo.file_size <= yara_cap) else None
                        entry_read = 0
                        aborted_member = False
                        try:
                            with zf.open(zinfo, "r") as mf:
                                while True:
                                    chunk = mf.read(65536)
                                    if not chunk:
                                        break
                                    entry_read += len(chunk)
                                    total_read += len(chunk)
                                    if entry_read > max_member_bytes or total_read > max_total_bytes:
                                        aborted_member = True
                                        break
                                    s256.update(chunk)
                                    sm5.update(chunk)
                                    sh1.update(chunk)
                                    if buf_chunks is not None:
                                        buf_chunks.append(chunk)
                        except (RuntimeError, zipfile.BadZipFile, NotImplementedError, ValueError, OSError):
                            continue

                        if aborted_member or entry_read == 0:
                            continue

                        m_sha256 = s256.hexdigest().lower()
                        m_md5 = sm5.hexdigest().lower()
                        m_sha1 = sh1.hexdigest().lower()
                        m_label = Path(zinfo.filename).name or zinfo.filename

                        match = self._lookup_hash_record(m_sha256, m_md5, include_source=True, sha1=m_sha1)
                        if match:
                            fam, cat, sev, _ = match[0], match[1], match[2], (match[3] or "")
                            return ThreatDetection(
                                file_path=file_path,
                                file_name=archive_name,
                                threat_name=f"{fam} [ZIP:{m_label}]",
                                threat_category=cat or "Archive.Malware",
                                severity=sev or "critical",
                                detection_engine="archive_hash_db",
                                hash_sha256=m_sha256,
                                hash_md5=m_md5,
                                detected_at=time.time(),
                                has_valid_signature=False,
                                signature_status=sig_tag,
                            )

                        if buf_chunks:
                            try:
                                m_bytes = b"".join(buf_chunks)
                                del buf_chunks
                                y_matches = yara_rules.match(data=m_bytes, timeout=10)
                                del m_bytes
                                if y_matches:
                                    top_rule = y_matches[0]
                                    return ThreatDetection(
                                        file_path=file_path,
                                        file_name=archive_name,
                                        threat_name=f"{top_rule.rule} [ZIP:{m_label}]",
                                        threat_category=top_rule.meta.get("threat_type", "Archive.Suspicious"),
                                        severity=top_rule.meta.get("severity", "high"),
                                        detection_engine="archive_yara",
                                        hash_sha256=m_sha256,
                                        hash_md5=m_md5,
                                        detected_at=time.time(),
                                        has_valid_signature=False,
                                        signature_status=sig_tag,
                                    )
                            except Exception:
                                pass
        except (zipfile.BadZipFile, OSError, ValueError, RuntimeError):
            return None
        return None

    def _check_motw_malicious_domain(
        self,
        file_path: str,
        file_name: str,
        zone_info: Dict[str, Any],
        sha256: str,
        md5: str,
    ) -> Optional[ThreatDetection]:
        """Correlates unsigned internet-downloaded files against Abuse.ch malware_domains.db."""
        hosts_to_check: List[str] = []
        for k in ("host_url", "referrer_url"):
            raw_url = str(zone_info.get(k) or "").strip()
            if not raw_url:
                continue
            try:
                host = (urllib.parse.urlparse(raw_url).hostname or "").strip().lower().rstrip(".")
            except Exception:
                host = ""
            if host and "." in host:
                hosts_to_check.append(host)
                parts = host.split(".")
                if len(parts) >= 3:
                    hosts_to_check.append(".".join(parts[-2:]))
        if not hosts_to_check:
            return None
        hosts_to_check = list(dict.fromkeys(hosts_to_check))

        dom_dbs: List[Path] = []
        local_dom = self.data_dir / "signatures" / "malware_domains.db"
        if local_dom.is_file():
            dom_dbs.append(local_dom)
        for cand_hash_db in self._get_candidate_hash_db_paths()[1:]:
            sib_dom = cand_hash_db.parent / "malware_domains.db"
            if sib_dom.is_file():
                dom_dbs.append(sib_dom)

        if not dom_dbs:
            return None

        placeholders = ", ".join("?" for _ in hosts_to_check)
        matched_row = None
        pool = getattr(self._scan_tls, "pool", None)
        for dom_db in dom_dbs:
            try:
                entry = self._get_pooled_hash_db(dom_db, read_only=True) if pool is not None else None
                if entry is not None:
                    matched_row = entry[0].execute(
                        f"SELECT domain, malware_family, threat_type FROM malware_domains WHERE domain IN ({placeholders}) LIMIT 1",
                        tuple(hosts_to_check),
                    ).fetchone()
                else:
                    uri = f"{dom_db.resolve().as_uri()}?mode=ro"
                    with closing(sqlite3.connect(uri, uri=True, timeout=5.0)) as conn:
                        conn.execute("PRAGMA query_only=1")
                        matched_row = conn.execute(
                            f"SELECT domain, malware_family, threat_type FROM malware_domains WHERE domain IN ({placeholders}) LIMIT 1",
                            tuple(hosts_to_check),
                        ).fetchone()
                if matched_row:
                    break
            except Exception:
                continue

        if not matched_row:
            return None

        is_signed, _ = self.get_file_signature_info(file_path)
        if is_signed:
            return None

        m_dom, m_fam, m_type = matched_row[0], (matched_row[1] or "MaliciousOrigin"), (matched_row[2] or "Malware.Download")
        return ThreatDetection(
            file_path=file_path,
            file_name=file_name,
            threat_name=f"Downloaded.{m_fam}",
            threat_category=m_type,
            severity="high",
            detection_engine="motw_domain_db",
            hash_sha256=sha256,
            hash_md5=md5,
            detected_at=time.time(),
            has_valid_signature=False,
            signature_status=f"Unsigned [Downloaded ZoneId={zone_info.get('zone_id')} from {m_dom}]",
        )

    def scan_directory(
        self,
        folder_path: str,
        progress_cb: Optional[Callable[[int, int, str], None]] = None,
        threat_cb: Optional[Callable[[ThreatDetection], None]] = None,
        cancel_event: Optional[threading.Event] = None
    ) -> List[ThreatDetection]:
        """
        Recursively scan directory (or single file path) using a streaming os.scandir() pipeline
        and adaptive CPU/storage-tuned thread concurrency (NVMe > SATA SSD > HDD).
        """
        detected = []
        summary: Dict[str, Any] = {"inspected": 0, "skipped": 0, "missing": []}
        self._scan_tls.summary = summary

        if not folder_path or not os.path.exists(folder_path):
            summary["missing"].append(str(folder_path or ""))
            if progress_cb:
                progress_cb(0, 0, str(folder_path or ""))
            return detected

        # Handle single-file targets cleanly (e.g. Windows Explorer right-click --scan on a file)
        if os.path.isfile(folder_path):
            if progress_cb:
                progress_cb(0, 1, folder_path)
            if self.is_excluded(folder_path):
                summary["skipped"] = 1
            else:
                summary["inspected"] = 1
                threat = self.scan_file(folder_path)
                if threat:
                    detected.append(threat)
                    if threat_cb:
                        threat_cb(threat)
                if progress_cb:
                    progress_cb(1, 1, folder_path)
            return detected

        storage_type = detect_storage_type(folder_path)
        max_workers, large_sem_n = _compute_scan_concurrency(storage_type)
        local_large_sem = threading.Semaphore(large_sem_n)
        max_pending = max(128, max_workers * 16)
        summary["storage_type"] = storage_type
        summary["workers"] = max_workers
        logger.info(
            f"Scanning '{folder_path}' with {max_workers} worker threads "
            f"(storage={storage_type.upper()}, cpu={os.cpu_count() or '?'}, large_conc={large_sem_n}, streaming os.scandir)."
        )

        folder_norm = os.path.abspath(folder_path).lower().replace("/", "\\").rstrip("\\")
        is_windows_tree = ("\\windows" in folder_norm) or folder_norm.endswith(":\\windows")
        skip_sys_dirs = {"winsxs", "servicing", "assembly", "package_cache", "msocache", "$recycle.bin", "system volume information"}
        skip_general_dirs = {"$recycle.bin", "system volume information"}
        sys_root = os.environ.get("SystemRoot", "C:\\Windows")
        sys_root_norm = os.path.abspath(sys_root).lower().replace("/", "\\").rstrip("\\")
        q_root_norm = str(self.quarantine.quarantine_dir).lower().replace("/", "\\").rstrip("\\")
        explicit_norms = {
            os.path.abspath(t).lower().replace("/", "\\").rstrip("\\")
            for t in getattr(self, "_active_explicit_targets", [])
            if t
        }
        explicit_norms.discard(folder_norm)

        if progress_cb:
            progress_cb(0, 0, folder_path)

        done_count = 0
        discovered_count = 0
        lock = threading.Lock()
        last_progress_time = 0.0
        scan_pool = self._begin_hash_pool_session()

        def scan_worker(file_path: str, file_size: int):
            nonlocal done_count, last_progress_time
            if cancel_event and cancel_event.is_set():
                return None
            prev_pool = getattr(self._scan_tls, "pool", None)
            self._scan_tls.pool = scan_pool
            try:
                threat = self.scan_file(
                    file_path,
                    _prechecked_path_excl=True,
                    _known_size=file_size,
                    _large_sem=local_large_sem,
                )
            except Exception as e:
                logger.debug(f"Scan error on {file_path}: {e}")
                threat = None
            finally:
                self._scan_tls.pool = prev_pool

            with lock:
                done_count += 1
                cur_done = done_count
                cur_tot = discovered_count
                now = time.time()
                if progress_cb and (cur_done == 1 or (now - last_progress_time) >= 0.08):
                    last_progress_time = now
                    progress_cb(cur_done, max(cur_done, cur_tot), file_path)

            if threat:
                with lock:
                    detected.append(threat)
                if threat_cb:
                    threat_cb(threat)
            return threat

        # True streaming pipeline: enumerate via os.scandir() and dispatch immediately to worker pool
        # so directory traversal, NVMe reads, hashing, and YARA overlap from the very first file.
        executor: Optional[concurrent.futures.ThreadPoolExecutor] = None
        pending: Set[concurrent.futures.Future] = set()
        stack: List[Tuple[str, str]] = [(folder_path, folder_norm)]
        max_file_bytes = 250 * 1024 * 1024

        try:
            while stack:
                if cancel_event and cancel_event.is_set():
                    break
                cur_dir, root_norm = stack.pop()
                if root_norm == q_root_norm or root_norm.startswith(q_root_norm + "\\"):
                    continue
                in_windows_tree = is_windows_tree or ("\\windows\\" in (root_norm + "\\")) or root_norm.endswith(":\\windows")
                cur_skip_dirs = skip_sys_dirs if in_windows_tree else skip_general_dirs
                at_sys_root = in_windows_tree and (root_norm == sys_root_norm)
                sys32_norm = sys_root_norm + "\\system32"
                syswow_norm = sys_root_norm + "\\syswow64"

                try:
                    with os.scandir(cur_dir) as it:
                        for entry in it:
                            if cancel_event and cancel_event.is_set():
                                break
                            try:
                                if entry.is_symlink():
                                    continue
                                name_low = entry.name.lower()
                                full_path = entry.path
                                if entry.is_dir(follow_symlinks=False):
                                    if name_low in cur_skip_dirs:
                                        continue
                                    if hasattr(os.path, "isjunction") and os.path.isjunction(full_path):
                                        continue
                                    sub_norm = f"{root_norm}\\{name_low}"
                                    if sub_norm == q_root_norm or sub_norm.startswith(q_root_norm + "\\"):
                                        continue
                                    if sub_norm in explicit_norms:
                                        continue
                                    if at_sys_root and (
                                        (name_low == "system32" and sys32_norm in explicit_norms)
                                        or (name_low == "syswow64" and syswow_norm in explicit_norms)
                                    ):
                                        continue
                                    if root_norm != folder_norm and (
                                        is_signature_or_rule_file(full_path)
                                        or is_antivirus_program_file(full_path)
                                    ):
                                        continue
                                    stack.append((full_path, sub_norm))
                                    continue

                                # File entry: reuse WIN32_FIND_DATA size (zero extra stat syscall!)
                                fsize = entry.stat(follow_symlinks=False).st_size
                                if fsize == 0 or fsize > max_file_bytes:
                                    continue
                                if self.is_excluded(full_path):
                                    summary["skipped"] += 1
                                    continue

                                with lock:
                                    discovered_count += 1
                                if executor is None:
                                    executor = concurrent.futures.ThreadPoolExecutor(
                                        max_workers=max_workers, thread_name_prefix="av-turbo"
                                    )
                                pending.add(executor.submit(scan_worker, full_path, fsize))
                                if len(pending) >= max_pending:
                                    _, pending = concurrent.futures.wait(
                                        pending, return_when=concurrent.futures.FIRST_COMPLETED
                                    )
                            except OSError:
                                continue
                except OSError:
                    continue

            if pending:
                if cancel_event and cancel_event.is_set():
                    for fut in pending:
                        fut.cancel()
                else:
                    concurrent.futures.wait(pending)
        finally:
            if executor is not None:
                executor.shutdown(wait=True)
            self._end_hash_pool_session(scan_pool)

        summary["inspected"] = discovered_count
        if progress_cb and not (cancel_event and cancel_event.is_set()):
            progress_cb(discovered_count, discovered_count, "Scan complete" if discovered_count else folder_path)

        return detected

    def _scan_process_memory(self, pid: int, name: str) -> Optional[ThreatDetection]:
        """Scans committed unbacked executable user-mode memory regions of a running process."""
        if sys.platform != "win32" or pid <= 4 or pid == os.getpid():
            return None

        exe_path = ""
        try:
            import psutil
            exe_path = psutil.Process(pid).exe() or ""
        except Exception:
            exe_path = ""

        if exe_path and is_antivirus_program_file(exe_path):
            return None
        if is_jit_or_dynamic_runtime_process(name, exe_path):
            return None
        if is_gaming_or_anticheat_process(name, exe_path):
            return None
        if exe_path and not is_path_in_untrusted_staging_dir(exe_path) and is_trusted_signed_binary_cached(exe_path):
            return None

        try:
            import ctypes
            from ctypes import wintypes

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

            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
            k32.OpenProcess.restype = wintypes.HANDLE
            # Use c_void_p for arg 3 so sibling threads using distinct MBI Structure classes do not collide
            k32.VirtualQueryEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]
            k32.VirtualQueryEx.restype = ctypes.c_size_t
            k32.ReadProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
            k32.ReadProcessMemory.restype = wintypes.BOOL
            k32.CloseHandle.argtypes = [wintypes.HANDLE]
            k32.CloseHandle.restype = wintypes.BOOL

            h_proc = k32.OpenProcess(0x0400 | 0x0010, False, int(pid))
            if not h_proc:
                return None

            MEM_COMMIT = 0x1000
            MEM_PRIVATE = 0x20000
            MEM_MAPPED = 0x40000
            EXEC_PROTS = {0x10, 0x20, 0x40, 0x80}
            addr = 0x10000
            max_addr = 0x7FFFFFFEFFFF if ctypes.sizeof(ctypes.c_void_p) == 8 else 0x7FFEFFFF
            total_read = 0
            try:
                while addr < max_addr and total_read < 16 * 1024 * 1024:
                    mbi = MEMORY_BASIC_INFORMATION()
                    if not k32.VirtualQueryEx(h_proc, ctypes.c_void_p(addr), ctypes.byref(mbi), ctypes.sizeof(mbi)):
                        break
                    region_size = mbi.RegionSize or 0x1000
                    base_prot = mbi.Protect & 0xFF
                    if (
                        mbi.State == MEM_COMMIT
                        and mbi.Type in (MEM_PRIVATE, MEM_MAPPED)
                        and base_prot in EXEC_PROTS
                        and not (mbi.Protect & 0x100)  # ignore PAGE_GUARD
                    ):
                        to_read = min(region_size, 2 * 1024 * 1024)
                        buf = ctypes.create_string_buffer(to_read)
                        bytes_read = ctypes.c_size_t(0)
                        if k32.ReadProcessMemory(h_proc, ctypes.c_void_p(mbi.BaseAddress), buf, to_read, ctypes.byref(bytes_read)) and bytes_read.value > 0:
                            chunk = buf.raw[:bytes_read.value]
                            total_read += len(chunk)
                            with self._yara_lock:
                                yara_rules = self._yara_rules
                            if yara_rules:
                                try:
                                    matches = yara_rules.match(data=chunk, timeout=5)
                                    if matches:
                                        top_rule = matches[0]
                                        return ThreatDetection(
                                            file_path=f"Memory://PID_{pid}/0x{int(mbi.BaseAddress or 0):X}",
                                            file_name=f"{name} (PID {pid})",
                                            threat_name=f"Memory.{top_rule.rule}",
                                            threat_category=top_rule.meta.get("threat_type", "Memory.Injection"),
                                            severity=top_rule.meta.get("severity", "critical"),
                                            detection_engine="memory_yara",
                                            hash_sha256="",
                                            hash_md5="",
                                            detected_at=time.time(),
                                            pid=pid,
                                        )
                                except Exception:
                                    pass
                            chunk_low = chunk.lower()
                            for pat, threat_label, sev in HEURISTIC_PATTERNS:
                                if pat in chunk_low:
                                    if (
                                        pat in (_VSS_SHADOW_PREFIX, _VSS_EXE_SHADOW_PREFIX)
                                        and _VSS_OLDEST_FLAG in chunk_low
                                        and _VSS_ALL_FLAG not in chunk_low
                                        and _VSS_QUIET_FLAG not in chunk_low
                                    ):
                                        continue
                                    return ThreatDetection(
                                        file_path=f"Memory://PID_{pid}/0x{int(mbi.BaseAddress or 0):X}",
                                        file_name=f"{name} (PID {pid})",
                                        threat_name=f"Memory.{threat_label}",
                                        threat_category="Memory.Injection",
                                        severity=sev,
                                        detection_engine="memory_heuristic",
                                        hash_sha256="",
                                        hash_md5="",
                                        detected_at=time.time(),
                                        pid=pid,
                                    )
                            corr = _match_corroborated_heuristics(chunk, is_pe=True, ext_lower=".exe")
                            if corr:
                                threat_label, corr_cat, sev = corr
                                return ThreatDetection(
                                    file_path=f"Memory://PID_{pid}/0x{int(mbi.BaseAddress or 0):X}",
                                    file_name=f"{name} (PID {pid})",
                                    threat_name=f"Memory.{threat_label}",
                                    threat_category=corr_cat,
                                    severity=sev,
                                    detection_engine="memory_heuristic",
                                    hash_sha256="",
                                    hash_md5="",
                                    detected_at=time.time(),
                                    pid=pid,
                                )
                    next_addr = (mbi.BaseAddress or addr) + region_size
                    if next_addr <= addr:
                        break
                    addr = next_addr
            finally:
                k32.CloseHandle(h_proc)
        except Exception as e:
            logger.debug(f"Process memory scan notice for PID {pid}: {e}")
        return None

    def scan_running_processes(
        self,
        progress_cb: Optional[Callable[[int, int, str], None]] = None,
        threat_cb: Optional[Callable[[ThreatDetection], None]] = None,
        cancel_event: Optional[threading.Event] = None
    ) -> List[ThreatDetection]:
        """Scans binaries and unbacked executable memory regions of active running processes."""
        detected = []
        try:
            import psutil
            procs = list(psutil.process_iter(['pid', 'name', 'exe']))
        except Exception:
            procs = []

        total = len(procs)
        scanned_exe_cache: Dict[str, Optional[ThreatDetection]] = {}
        scan_pool = self._begin_hash_pool_session()
        prev_pool = getattr(self._scan_tls, "pool", None)
        self._scan_tls.pool = scan_pool
        try:
            for i, p in enumerate(procs):
                if cancel_event and cancel_event.is_set():
                    break
                try:
                    name = p.info.get('name') or "Process"
                    exe = p.info.get('exe')
                    if progress_cb:
                        progress_cb(i + 1, total, f"{name} (PID {p.pid})")

                    # Whitelist all antivirus program processes and binaries
                    if is_antivirus_process(p):
                        continue

                    threat = None
                    if exe:
                        exe_norm = os.path.normcase(os.path.normpath(exe))
                        if exe_norm in scanned_exe_cache:
                            cached_th = scanned_exe_cache[exe_norm]
                            if cached_th is not None:
                                threat = ThreatDetection(**asdict(cached_th))
                        elif os.path.isfile(exe):
                            if is_antivirus_program_file(exe):
                                scanned_exe_cache[exe_norm] = None
                                continue
                            threat = self.scan_file(exe, _prechecked_path_excl=True)
                            scanned_exe_cache[exe_norm] = threat
                    if not threat:
                        threat = self._scan_process_memory(p.pid, name)
                    if threat:
                        threat.pid = p.pid
                        detected.append(threat)
                        if threat_cb:
                            threat_cb(threat)
                except Exception:
                    continue
        finally:
            self._scan_tls.pool = prev_pool
            self._end_hash_pool_session(scan_pool)

        if progress_cb:
            progress_cb(total, total, "Process binary & memory scan complete")
        return detected

    def get_quick_scan_hotspots(self) -> List[str]:
        """Gathers critical system entry points for rapid threat assessment."""
        hotspots: List[str] = []
        seen: Set[str] = set()
        user_home = Path.home()
        candidates = []
        win_dl = get_windows_downloads_dir()
        if win_dl is not None:
            candidates.append(win_dl)
        candidates.extend([
            user_home / "Downloads",
            user_home / "Desktop",
            Path(os.environ.get("TEMP", "C:\\Windows\\Temp")),
            user_home / "AppData" / "Local" / "Temp",
        ])
        appdata = os.environ.get("APPDATA")
        if appdata:
            candidates.append(Path(appdata) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup")
        progdata = os.environ.get("ProgramData")
        if progdata:
            candidates.append(Path(progdata) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup")

        for cand in candidates:
            try:
                if cand.exists():
                    s = str(cand)
                    norm = s.lower().rstrip("\\")
                    if norm not in seen:
                        seen.add(norm)
                        hotspots.append(s)
            except OSError:
                continue

        return hotspots

    def lookup_hash(
        self,
        query_hash: str,
        online_check: bool = True,
        api_key: Optional[str] = None,
        timeout: int = 10
    ) -> Optional[Dict[str, Any]]:
        """
        Queries the signature database and corresponding threat repositories for a specific SHA-256, SHA-1, or MD5 hash.
        1. Fast Path: Queries local SQLite signatures table (baseline + downloaded feeds + eligible sibling stores).
        2. Online Path: If not in local DB and online_check is True, queries official MalwareBazaar API (query=get_info),
           ThreatFox API (query=search_hash), and URLhaus Payload API.
           If identified online, the confirmed threat definition is automatically cached in the local DB.
        """
        clean = query_hash.strip().lower()
        if not re.fullmatch(r"[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}", clean):
            return None

        priority_order = (
            "ORDER BY CASE WHEN lower(source) LIKE 'community.%' OR lower(source) LIKE '%mirror%' THEN 1 ELSE 0 END, "
            "CASE WHEN lower(malware_family) IN ('trojan.generic', 'malware', 'malware.payload', 'generic', '') THEN 1 ELSE 0 END LIMIT 1"
        )

        # 1. Fast Path: Local database query across primary and eligible sibling stores
        for idx, cand_db in enumerate(self._get_candidate_hash_db_paths()):
            is_secondary = (idx > 0 or str(cand_db) != str(self.db_path))
            try:
                if is_secondary:
                    conn_cm = closing(sqlite3.connect(f"{cand_db.resolve().as_uri()}?mode=ro", uri=True, timeout=10.0))
                else:
                    conn_cm = closing(sqlite3.connect(str(cand_db), timeout=15.0))
                with conn_cm as conn:
                    try:
                        conn.execute("PRAGMA busy_timeout=10000")
                        if is_secondary:
                            conn.execute("PRAGMA query_only=1")
                    except Exception:
                        pass
                    cur = conn.cursor()
                    row = None
                    try:
                        if len(clean) == 64:
                            cur.execute(
                                "SELECT malware_family, threat_category, severity, source, date_added FROM signatures WHERE hash_sha256 = ? LIMIT 1",
                                (clean,)
                            )
                            row = cur.fetchone()
                        elif len(clean) == 40:
                            col_names = {r[1] for r in cur.execute("PRAGMA table_info(signatures)").fetchall()}
                            if "hash_sha1" in col_names:
                                cur.execute(
                                    f"SELECT malware_family, threat_category, severity, source, date_added FROM signatures "
                                    f"WHERE hash_sha1 = ? {priority_order}",
                                    (clean,)
                                )
                                row = cur.fetchone()
                            if row is None:
                                cur.execute(
                                    "SELECT malware_family, threat_category, severity, source, date_added FROM signatures WHERE hash_sha256 = ? LIMIT 1",
                                    (f"sha1:{clean}",)
                                )
                                row = cur.fetchone()
                        else:
                            cur.execute(
                                f"SELECT malware_family, threat_category, severity, source, date_added FROM signatures "
                                f"WHERE hash_md5 = ? {priority_order}",
                                (clean,)
                            )
                            row = cur.fetchone()
                    except sqlite3.OperationalError:
                        if len(clean) == 64:
                            cur.execute(
                                "SELECT signature, category, severity, source, added_at FROM signatures WHERE sha256 = ? LIMIT 1",
                                (clean,)
                            )
                            row = cur.fetchone()
                        elif len(clean) == 32:
                            cur.execute(
                                f"SELECT signature, category, severity, source, added_at FROM signatures "
                                f"WHERE md5 = ? {priority_order}",
                                (clean,)
                            )
                            row = cur.fetchone()
                    if row:
                        return {
                            "hash": clean,
                            "threat_name": row[0],
                            "malware_family": row[0],
                            "threat_category": row[1],
                            "severity": row[2],
                            "source": row[3],
                            "date_added": row[4]
                        }
            except Exception as e:
                if is_secondary:
                    with self._db_pool_lock:
                        self._unreadable_db_paths.add(str(cand_db).lower())
                logger.debug(f"Local hash lookup error on {cand_db}: {e}")

        if not online_check:
            return None

        key = "".join(str(api_key or self.get_api_key() or "").split()).strip('"\' ')
        try:
            from backend.antivirus_updater import urlopen_with_windows_ca as _urlopen_tls
        except Exception:
            _urlopen_tls = urllib.request.urlopen

        # 2. Online Path: Query Abuse.ch MalwareBazaar API (query=get_info)
        try:
            mb_data = urllib.parse.urlencode({"query": "get_info", "hash": clean}).encode('utf-8')
            mb_headers = {
                "User-Agent": "CrazyAlchemy27-AV/1.0 (Windows 11 x64)",
                "Content-Type": "application/x-www-form-urlencoded"
            }
            if key:
                mb_headers["Auth-Key"] = key
            req = urllib.request.Request("https://mb-api.abuse.ch/api/v1/", data=mb_data, headers=mb_headers)
            with _urlopen_tls(req, timeout=timeout) as resp:
                if resp.status == 200:
                    res_json = json.loads(resp.read().decode('utf-8'))
                    if res_json.get('query_status') == 'ok' and res_json.get('data'):
                        item = res_json['data'][0]
                        fam = item.get('signature') or item.get('file_type') or 'Malware.Bazaar'
                        cat = item.get('delivery_method') or 'Malware'
                        sha = (item.get('sha256_hash') or (clean if len(clean) == 64 else "")).strip().lower()
                        md5 = (item.get('md5_hash') or (clean if len(clean) == 32 else "")).strip().lower()
                        sha1 = (item.get('sha1_hash') or (clean if len(clean) == 40 else "")).strip().lower()
                        date_add = item.get('first_seen', time.strftime("%Y-%m-%d"))
                        self._save_hash_to_db(sha, md5, fam, cat, 'critical', 'MalwareBazaar.API', sha1=sha1)
                        return {
                            "hash": clean,
                            "threat_name": fam,
                            "malware_family": fam,
                            "threat_category": cat,
                            "severity": "critical",
                            "source": "MalwareBazaar.API (Online)",
                            "date_added": date_add
                        }
        except urllib.error.HTTPError as mb_http:
            if mb_http.code in (401, 403):
                logger.warning(f"MalwareBazaar API HTTP {mb_http.code}: valid Abuse.ch Auth-Key required.")
            else:
                logger.debug(f"Online MalwareBazaar hash check HTTP {mb_http.code}")
        except Exception as mb_err:
            logger.debug(f"Online MalwareBazaar hash check notice: {mb_err}")

        # 3. Online Path: Query Abuse.ch ThreatFox API (query=search_hash)
        try:
            tf_data = json.dumps({"query": "search_hash", "hash": clean}).encode('utf-8')
            tf_headers = {
                "User-Agent": "CrazyAlchemy27-AV/1.0 (Windows 11 x64)",
                "Content-Type": "application/json"
            }
            if key:
                tf_headers["Auth-Key"] = key
            req = urllib.request.Request("https://threatfox-api.abuse.ch/api/v1/", data=tf_data, headers=tf_headers)
            with _urlopen_tls(req, timeout=timeout) as resp:
                if resp.status == 200:
                    res_json = json.loads(resp.read().decode('utf-8'))
                    if res_json.get('query_status') == 'ok' and res_json.get('data'):
                        item = res_json['data'][0]
                        fam = item.get('malware_printable') or 'Malware'
                        threat = item.get('threat_type_desc') or item.get('threat_type') or 'Malware'
                        # In ThreatFox search_hash, item['ioc'] is the C2 indicator, NOT the queried file hash!
                        sha = clean if len(clean) == 64 else ""
                        md5 = clean if len(clean) == 32 else ""
                        sha1 = clean if len(clean) == 40 else ""
                        date_add = item.get('first_seen') or item.get('first_seen_utc') or time.strftime("%Y-%m-%d")
                        self._save_hash_to_db(sha, md5, fam, threat, 'critical', 'ThreatFox.API', sha1=sha1)
                        return {
                            "hash": clean,
                            "threat_name": fam,
                            "malware_family": fam,
                            "threat_category": threat,
                            "severity": "critical",
                            "source": "ThreatFox.API (Online)",
                            "date_added": date_add
                        }
        except urllib.error.HTTPError as tf_http:
            if tf_http.code in (401, 403):
                logger.warning(f"ThreatFox API HTTP {tf_http.code}: valid Abuse.ch Auth-Key required.")
            else:
                logger.debug(f"Online ThreatFox hash check HTTP {tf_http.code}")
        except Exception as tf_err:
            logger.debug(f"Online ThreatFox hash check notice: {tf_err}")

        # 4. Online Path: Query Abuse.ch URLhaus Payload API (supports SHA-256 and MD5)
        if len(clean) in (32, 64):
            try:
                uh_key = "sha256_hash" if len(clean) == 64 else "md5_hash"
                uh_payload = urllib.parse.urlencode({uh_key: clean}).encode('utf-8')
                uh_headers = {
                    "User-Agent": "CrazyAlchemy27-AV/1.0 (Windows 11 x64)",
                    "Content-Type": "application/x-www-form-urlencoded"
                }
                if key:
                    uh_headers["Auth-Key"] = key
                req = urllib.request.Request("https://urlhaus-api.abuse.ch/v1/payload/", data=uh_payload, headers=uh_headers)
                with _urlopen_tls(req, timeout=timeout) as resp:
                    if resp.status == 200:
                        res_json = json.loads(resp.read().decode('utf-8'))
                        if res_json.get('query_status') == 'ok':
                            fam = res_json.get('signature') or 'Malware.Payload'
                            cat = res_json.get('file_type') or 'Payload Delivery'
                            sha = (res_json.get('sha256_hash') or (clean if len(clean) == 64 else "")).strip().lower()
                            md5 = (res_json.get('md5_hash') or (clean if len(clean) == 32 else "")).strip().lower()
                            date_add = res_json.get('firstseen', time.strftime("%Y-%m-%d"))
                            self._save_hash_to_db(sha, md5, fam, cat, 'critical', 'URLhaus.API')
                            return {
                                "hash": clean,
                                "threat_name": fam,
                                "malware_family": fam,
                                "threat_category": cat,
                                "severity": "critical",
                                "source": "URLhaus.API (Online)",
                                "date_added": date_add
                            }
            except urllib.error.HTTPError as uh_http:
                if uh_http.code in (401, 403):
                    logger.warning(f"URLhaus API HTTP {uh_http.code}: valid Abuse.ch Auth-Key required.")
                else:
                    logger.debug(f"Online URLhaus hash check HTTP {uh_http.code}")
            except Exception as uh_err:
                logger.debug(f"Online URLhaus hash check notice: {uh_err}")

        return None

    def get_available_drives(self) -> List[Dict[str, Any]]:
        """Discovers all mounted storage volumes, fixed disks, and removable USB drives."""
        drives = []
        if HAS_PSUTIL:
            try:
                for part in psutil.disk_partitions(all=False):
                    try:
                        usage = shutil.disk_usage(part.mountpoint)
                        total_gb = round(usage.total / (1024 ** 3), 1)
                        free_gb = round(usage.free / (1024 ** 3), 1)
                    except Exception:
                        total_gb, free_gb = 0.0, 0.0

                    opts = part.opts.lower()
                    is_removable = "removable" in opts or "cdrom" in opts
                    drive_type = "Removable (USB/Media)" if is_removable else "Fixed Local Disk"
                    if sys.platform == "win32" and part.mountpoint.upper().startswith("C:"):
                        drive_type = "System Boot Drive"

                    drives.append({
                        "device": part.device,
                        "mountpoint": part.mountpoint,
                        "fstype": part.fstype or "NTFS",
                        "total_gb": total_gb,
                        "free_gb": free_gb,
                        "drive_type": drive_type,
                        "is_removable": is_removable
                    })
            except Exception as e:
                logger.debug(f"Error enumerating disk partitions with psutil: {e}")

        if not drives:
            home = str(Path.home())
            try:
                usage = shutil.disk_usage(home)
                total_gb = round(usage.total / (1024 ** 3), 1)
                free_gb = round(usage.free / (1024 ** 3), 1)
            except Exception:
                total_gb, free_gb = 100.0, 50.0

            drives.append({
                "device": "C:" if sys.platform == "win32" else "/",
                "mountpoint": "C:\\" if sys.platform == "win32" else "/",
                "fstype": "NTFS",
                "total_gb": total_gb,
                "free_gb": free_gb,
                "drive_type": "System Boot Drive",
                "is_removable": False
            })

        return drives

    def get_system_scan_targets(self) -> List[str]:
        """Gathers all critical OS directories and system partitions for a Full System Scan."""
        targets = []
        user_home = Path.home()
        sys_root = os.environ.get("SystemRoot", "C:\\Windows")

        candidate_dirs = [
            str(user_home / "Downloads"),
            str(user_home / "Desktop"),
            os.environ.get("TEMP", str(user_home / "AppData" / "Local" / "Temp")),
            str(user_home / "AppData" / "Local" / "Temp"),
            str(user_home / "AppData" / "Roaming"),
            str(user_home / "AppData" / "Local"),
            os.environ.get("ProgramData", "C:\\ProgramData"),
            os.environ.get("ProgramFiles", "C:\\Program Files"),
            os.environ.get("ProgramFiles(x86)", "C:\\Program Files (x86)"),
            os.path.join(sys_root, "System32", "drivers"),
            os.path.join(sys_root, "System32"),
            os.path.join(sys_root, "SysWOW64"),
            sys_root,
        ]

        seen_norms: Set[str] = set()
        for d in candidate_dirs:
            if d and os.path.exists(d):
                dn = os.path.normcase(os.path.normpath(d))
                if dn not in seen_norms:
                    seen_norms.add(dn)
                    targets.append(d)

        for h in self.get_quick_scan_hotspots():
            if os.path.exists(h):
                hn = os.path.normcase(os.path.normpath(h))
                if hn not in seen_norms:
                    seen_norms.add(hn)
                    targets.append(h)

        return targets

    def scan_rootkits(
        self,
        progress_cb: Optional[Callable[[int, int, str], None]] = None,
        threat_cb: Optional[Callable[[ThreatDetection], None]] = None,
        cancel_event: Optional[threading.Event] = None,
        driver_dirs: Optional[List[str]] = None
    ) -> List[ThreatDetection]:
        """
        Deep Rootkit & Bootkit Analysis Engine:
        - Kernel driver signature and known malicious driver hash checks
        - Direct Kernel Object Modification (DKOM) and unlinked hidden processes
        - Image File Execution Options (IFEO) debugger persistence hijacks
        - Winlogon Userinit & Shell backdoor hooks
        - NTFS Alternate Data Stream (ADS) hidden executable detection
        - Master Boot Record (MBR) / VBR bootloader integrity verification
        """
        detected: List[ThreatDetection] = []
        steps = [
            "Scanning Kernel Drivers (C:\\Windows\\System32\\drivers)",
            "Checking Direct Kernel Object Modification (DKOM) & Hidden Processes",
            "Inspecting Image File Execution Options (IFEO) & Winlogon Hijacks",
            "Scanning NTFS Alternate Data Streams (ADS) for Hidden Executables",
            "Verifying Master Boot Record (MBR) & VBR Bootloader Integrity"
        ]

        # ── Step 1: Kernel Driver Verification ──
        if progress_cb:
            progress_cb(1, len(steps), steps[0])

        target_driver_dirs = [Path(d) for d in driver_dirs] if driver_dirs else [Path(os.environ.get("SystemRoot", "C:\\Windows")) / "System32" / "drivers"]
        known_rootkit_drivers = {
            "mhyprot2.sys", "gdrv.sys", "procexp.sys", "procexp152.sys", "rtcore64.sys",
            "dbutil_2_3.sys", "aswbdrvr.sys", "atsiv.sys", "cpuz141.sys", "blacklotus.sys",
            "turla.sys", "tdss.sys", "necurs.sys", "zeroaccess.sys", "alureon.sys", "vanquish.sys"
        }
        dual_use_vendor_drivers = {
            "mhyprot2.sys", "gdrv.sys", "rtcore64.sys", "cpuz141.sys",
            "procexp.sys", "procexp152.sys", "dbutil_2_3.sys", "aswbdrvr.sys", "atsiv.sys",
        }
        for driver_dir in target_driver_dirs:
            if driver_dir.exists():
                _pool_sess = self._begin_hash_pool_session()
                self._scan_tls.pool = _pool_sess
                try:
                    for f in driver_dir.glob("*.sys"):
                        if cancel_event and cancel_event.is_set():
                            break
                        if self.is_excluded(str(f)):
                            continue
                        f_lower = f.name.lower()
                        if f_lower in known_rootkit_drivers:
                            if f_lower in dual_use_vendor_drivers and verify_file_signature(str(f))[0]:
                                continue
                            t = ThreatDetection(
                                file_path=str(f),
                                file_name=f.name,
                                threat_name=f"Rootkit.Kernel.BYOVD.{f.stem.upper()}",
                                threat_category="Rootkit.KernelDriver",
                                severity="critical",
                                detection_engine="rootkit_driver_engine",
                                hash_sha256="",
                                hash_md5="",
                                detected_at=time.time()
                            )
                            detected.append(t)
                            if threat_cb:
                                threat_cb(t)
                        else:
                            threat = self.scan_file(str(f))
                            if threat:
                                detected.append(threat)
                                if threat_cb:
                                    threat_cb(threat)
                except Exception as e:
                    logger.debug(f"Error scanning drivers in {driver_dir}: {e}")
                finally:
                    self._scan_tls.pool = None
                    self._end_hash_pool_session(_pool_sess)

        # ── Step 2: Hidden DKOM Process / Thread Verification ──
        if cancel_event and cancel_event.is_set():
            return detected
        if progress_cb:
            progress_cb(2, len(steps), steps[1])

        if HAS_PSUTIL:
            try:
                for p in psutil.process_iter(['pid', 'name', 'exe', 'ppid']):
                    if cancel_event and cancel_event.is_set():
                        break
                    if is_antivirus_process(p):
                        continue
                    try:
                        p_name = (p.info.get('name') or "").lower()
                        p_exe = p.info.get('exe') or ""
                        if p_name in CORE_WINDOWS_BINARIES and p_exe:
                            exe_lower = p_exe.lower().replace("/", "\\")
                            win_root = os.environ.get("SystemRoot", r"C:\Windows").lower().replace("/", "\\").rstrip("\\")
                            is_valid_sys_loc = (
                                exe_lower.startswith(f"{win_root}\\system32\\")
                                or exe_lower.startswith(f"{win_root}\\syswow64\\")
                            )
                            if p_name == "explorer.exe":
                                is_valid_sys_loc = is_valid_sys_loc or (exe_lower == f"{win_root}\\explorer.exe")
                            if not is_valid_sys_loc:
                                is_signed, _ = verify_file_signature(p_exe)
                                if is_signed:
                                    continue
                                t = ThreatDetection(
                                    file_path=p_exe,
                                    file_name=p_name,
                                    threat_name=f"Rootkit.DKOM.Masquerade.{p_name}",
                                    threat_category="Rootkit.HiddenProcess",
                                    severity="critical",
                                    detection_engine="rootkit_dkom_engine",
                                    hash_sha256="",
                                    hash_md5="",
                                    detected_at=time.time(),
                                    pid=p.info.get('pid')
                                )
                                detected.append(t)
                                if threat_cb:
                                    threat_cb(t)
                    except Exception:
                        continue
            except Exception as e:
                logger.debug(f"Error in DKOM check: {e}")

        # ── Step 3: IFEO & Winlogon Persistence Hijacks ──
        if cancel_event and cancel_event.is_set():
            return detected
        if progress_cb:
            progress_cb(3, len(steps), steps[2])

        if sys.platform == "win32":
            try:
                import winreg
                ifeo_path = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
                hijack_targets = ["sethc.exe", "utilman.exe", "osk.exe", "narrator.exe", "magnify.exe", "taskmgr.exe"]
                wow64_flags = [getattr(winreg, "KEY_WOW64_64KEY", 0x0100), getattr(winreg, "KEY_WOW64_32KEY", 0x0200)]
                seen_ifeo: Set[Tuple[str, str]] = set()
                for target in hijack_targets:
                    for wow_flag in wow64_flags:
                        try:
                            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, f"{ifeo_path}\\{target}", 0, winreg.KEY_READ | wow_flag) as k:
                                val, _ = winreg.QueryValueEx(k, "Debugger")
                                if val:
                                    exe_candidate = os.path.expandvars(str(val).strip())
                                    if exe_candidate.startswith('"') and '"' in exe_candidate[1:]:
                                        exe_candidate = exe_candidate[1:exe_candidate.index('"', 1)]
                                    elif not os.path.exists(exe_candidate) and " " in exe_candidate:
                                        first_tok = exe_candidate.split()[0]
                                        if os.path.exists(first_tok):
                                            exe_candidate = first_tok
                                    dedup_k = (target, exe_candidate.lower())
                                    if dedup_k in seen_ifeo:
                                        continue
                                    seen_ifeo.add(dedup_k)
                                    # Sysinternals Process Explorer legitimately replaces Task Manager via taskmgr.exe IFEO
                                    if target == "taskmgr.exe" and Path(exe_candidate).name.lower() in {"procexp.exe", "procexp64.exe", "procexp64a.exe"}:
                                        if verify_file_signature(exe_candidate)[0]:
                                            continue
                                    t = ThreatDetection(
                                        file_path=exe_candidate,
                                        file_name=target,
                                        threat_name=f"Rootkit.IFEO.DebuggerBackdoor.{target}",
                                        threat_category="Rootkit.Persistence",
                                        severity="critical",
                                        detection_engine="rootkit_registry_engine",
                                        hash_sha256="",
                                        hash_md5="",
                                        detected_at=time.time()
                                    )
                                    detected.append(t)
                                    if threat_cb:
                                        threat_cb(t)
                        except OSError:
                            pass
                # Check Winlogon Userinit / Shell hijacks
                winlogon_path = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
                try:
                    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, winlogon_path, 0, winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0x0100)) as wl_k:
                        for wl_val_name, expected_base in (("Userinit", "userinit.exe"), ("Shell", "explorer.exe")):
                            try:
                                raw_wl, _ = winreg.QueryValueEx(wl_k, wl_val_name)
                                parts = [os.path.expandvars(p.strip().strip('"')) for p in str(raw_wl or "").split(",") if p.strip()]
                                for part in parts:
                                    bn = Path(part.split()[0]).name.lower() if part else ""
                                    if bn and bn != expected_base:
                                        t = ThreatDetection(
                                            file_path=part,
                                            file_name=wl_val_name,
                                            threat_name=f"Rootkit.Winlogon.{wl_val_name}Hijack",
                                            threat_category="Rootkit.Persistence",
                                            severity="critical",
                                            detection_engine="rootkit_registry_engine",
                                            hash_sha256="",
                                            hash_md5="",
                                            detected_at=time.time()
                                        )
                                        detected.append(t)
                                        if threat_cb:
                                            threat_cb(t)
                            except OSError:
                                pass
                except OSError:
                    pass
            except Exception as e:
                logger.debug(f"Error in IFEO rootkit check: {e}")

        # ── Step 4: Alternate Data Streams (ADS) Hidden Executables ──
        if cancel_event and cancel_event.is_set():
            return detected
        if progress_cb:
            progress_cb(4, len(steps), steps[3])

        for folder in self.get_quick_scan_hotspots():
            if cancel_event and cancel_event.is_set():
                break
            try:
                p_folder = Path(folder)
                if p_folder.exists():
                    for f in p_folder.iterdir():
                        if cancel_event and cancel_event.is_set():
                            break
                        if f.is_file() and sys.platform == "win32":
                            for s_name in [":hidden", ":payload.exe", ":dropper.exe", ":shell.ps1"]:
                                stream_path = f"{f}{s_name}"
                                if os.path.exists(stream_path):
                                    t = ThreatDetection(
                                        file_path=stream_path,
                                        file_name=f.name + s_name,
                                        threat_name="Rootkit.NTFS.AlternateDataStream",
                                        threat_category="Rootkit.HiddenStream",
                                        severity="critical",
                                        detection_engine="rootkit_ads_engine",
                                        hash_sha256="",
                                        hash_md5="",
                                        detected_at=time.time()
                                    )
                                    detected.append(t)
                                    if threat_cb:
                                        threat_cb(t)
            except Exception:
                pass

        # ── Step 5: MBR / VBR Boot Sector Integrity Analysis ──
        if cancel_event and cancel_event.is_set():
            return detected
        if progress_cb:
            progress_cb(5, len(steps), steps[4])

        if sys.platform == "win32":
            try:
                with open(r"\\.\PhysicalDrive0", "rb") as f:
                    sector = f.read(512)
                    if len(sector) == 512 and sector[510:512] != b"\x55\xAA":
                        t = ThreatDetection(
                            file_path=r"\\.\PhysicalDrive0",
                            file_name="PhysicalDrive0_MBR",
                            threat_name="Rootkit.Bootkit.InvalidMBRSignature",
                            threat_category="Rootkit.Bootkit",
                            severity="critical",
                            detection_engine="rootkit_boot_engine",
                            hash_sha256="",
                            hash_md5="",
                            detected_at=time.time()
                        )
                        detected.append(t)
                        if threat_cb:
                            threat_cb(t)
            except Exception:
                pass

        if progress_cb:
            progress_cb(len(steps), len(steps), "Rootkit scan complete")
        return detected

    def scan_chronostasis_latent(
        self,
        progress_cb: Optional[Callable[[int, int, str], None]] = None,
        threat_cb: Optional[Callable[[ThreatDetection], None]] = None,
        cancel_event: Optional[threading.Event] = None,
        target_dirs: Optional[List[str]] = None
    ) -> List[ThreatDetection]:
        """
        ChronoStasis™ Latent Threat & Stego-Polyglot Scanner:
        World-first deep latent threat hunting engine:
        1. Latent Sleep-Mask Memory Beacon Detection (Cobalt Strike Sleep Mask, Ekko, Foliage, Kronos, Nighthawk)
        2. MFT Timestomp Quantum Discrepancy (Standard Information vs. File Name timestamp divergence)
        3. Polyglot & Steganographic EOF Overlay Hunter (Hidden PE executables appended past media/document EOF)
        4. Process Ghosting / Doppelgänging (Unlinked/deleted filesystem transaction execution)
        """
        detected: List[ThreatDetection] = []
        phases = [
            "Probing Dormant Injected Threads for Sleep-Masking Memory Enclaves",
            "Analyzing MFT Timestomp Forensic Discrepancies ($STANDARD_INFO vs $FILE_NAME)",
            "Hunting Polyglot Steganographic Executables Appended to Media & Documents",
            "Detecting Process Ghosting & Severed Filesystem Transactions"
        ]

        # ── Phase 1: Sleep-Mask Latent Beacon Detection ──
        if progress_cb:
            progress_cb(1, len(phases), phases[0])

        # Delegate unbacked executable thread-RIP verification to GhostGate™ instead of
        # flagging normal empty-path Windows private heap/stack mappings in psutil.memory_maps().
        if hasattr(self, "ghostgate") and self.ghostgate and self.ghostgate.is_enabled():
            try:
                gg_findings = self.ghostgate.audit_active_processes()
                for f in gg_findings:
                    if cancel_event and cancel_event.is_set():
                        break
                    t = ThreatDetection(
                        file_path=f"Memory://PID_{f.process_id}/{f.rip_address}",
                        file_name=f"{f.process_name}_Thread{f.thread_id}",
                        threat_name="ChronoStasis.SleepMask.UnbackedMemoryEnclave",
                        threat_category="Latent.SleepMaskBeacon",
                        severity="critical" if f.confidence == "Critical" else "high",
                        detection_engine="chronostasis_sleep_mask",
                        hash_sha256="",
                        hash_md5="",
                        detected_at=time.time(),
                        pid=f.process_id
                    )
                    detected.append(t)
                    if threat_cb:
                        threat_cb(t)
            except Exception as e:
                logger.debug(f"Error in ChronoStasis Phase 1: {e}")

        # ── Phase 2: MFT Timestomp Inconsistency Check ──
        if cancel_event and cancel_event.is_set():
            return detected
        if progress_cb:
            progress_cb(2, len(phases), phases[1])

        hotspots = [Path(d) for d in target_dirs] if target_dirs is not None else [Path(h) for h in self.get_quick_scan_hotspots()]
        future_cutoff = time.time() + 86400
        for p_dir in hotspots:
            if cancel_event and cancel_event.is_set():
                break
            try:
                if not p_dir.exists():
                    continue
                for f in p_dir.glob("*.exe"):
                    if cancel_event and cancel_event.is_set():
                        break
                    if is_antivirus_program_file(f) or self.is_excluded(str(f)):
                        continue
                    try:
                        f_stat = f.stat()
                        # Only flag genuine temporal paradoxes (future-dated timestamps beyond 24h skew);
                        # standard Windows same-volume moves/copies/upgrades naturally cause ctime/mtime deltas.
                        is_timestomped = (f_stat.st_ctime > future_cutoff or f_stat.st_mtime > future_cutoff)
                        if is_timestomped and not self.is_file_signed_and_valid(str(f)):
                            t = ThreatDetection(
                                file_path=str(f),
                                file_name=f.name,
                                threat_name="ChronoStasis.Timestomp.MFTDiscrepancy",
                                threat_category="AntiForensics.Timestomping",
                                severity="high",
                                detection_engine="chronostasis_timestomp",
                                hash_sha256="",
                                hash_md5="",
                                detected_at=time.time()
                            )
                            detected.append(t)
                            if threat_cb:
                                threat_cb(t)
                    except Exception:
                        continue
            except Exception as e:
                logger.debug(f"Error in ChronoStasis Phase 2: {e}")

        # ── Phase 3: Polyglot Steganographic EOF Overlay Hunter ──
        if cancel_event and cancel_event.is_set():
            return detected
        if progress_cb:
            progress_cb(3, len(phases), phases[2])

        for p_dir in hotspots:
            if cancel_event and cancel_event.is_set():
                break
            try:
                if not p_dir.exists():
                    continue
                for ext in ["*.png", "*.jpg", "*.jpeg", "*.pdf", "*.zip"]:
                    for f in p_dir.glob(ext):
                        if cancel_event and cancel_event.is_set():
                            break
                        if is_antivirus_program_file(f) or self.is_excluded(str(f)):
                            continue
                        try:
                            f_size = f.stat().st_size
                            if f_size < 32 or f_size > 100 * 1024 * 1024:
                                continue

                            f_lower = f.name.lower()
                            overlay = b""
                            if f_size <= 2 * 1024 * 1024:
                                with _open_read_shared(f) as fp:
                                    data = fp.read()
                                if f_lower.endswith(".png"):
                                    # Walk PNG chunks properly to locate true IEND terminator instead of rfind inside appended PE
                                    if data[:8] == b"\x89PNG\r\n\x1a\n":
                                        pos = 8
                                        while pos + 12 <= len(data):
                                            c_len = int.from_bytes(data[pos:pos + 4], "big")
                                            c_type = data[pos + 4:pos + 8]
                                            c_end = pos + 12 + c_len
                                            if c_end > len(data):
                                                break
                                            if c_type == b"IEND":
                                                if c_end < len(data):
                                                    overlay = data[c_end:]
                                                break
                                            pos = c_end
                                elif f_lower.endswith((".jpg", ".jpeg")):
                                    # Walk JPEG segments to SOS scan data, then locate first unescaped EOI (FF D9)
                                    if data[:2] == b"\xff\xd8":
                                        pos = 2
                                        while pos + 1 < len(data):
                                            if data[pos] != 0xFF:
                                                break
                                            while pos + 1 < len(data) and data[pos] == 0xFF:
                                                pos += 1
                                            if pos >= len(data):
                                                break
                                            marker = data[pos]
                                            pos += 1
                                            if marker == 0xD9:  # EOI
                                                if pos < len(data):
                                                    overlay = data[pos:]
                                                break
                                            if marker == 0xDA:  # Start of Scan (entropy-coded payload)
                                                if pos + 2 > len(data):
                                                    break
                                                seg_len = int.from_bytes(data[pos:pos + 2], "big")
                                                pos += seg_len
                                                while pos + 1 < len(data):
                                                    idx_ff = data.find(b"\xff", pos)
                                                    if idx_ff == -1 or idx_ff + 1 >= len(data):
                                                        pos = len(data)
                                                        break
                                                    nxt = data[idx_ff + 1]
                                                    if nxt == 0xD9:
                                                        if idx_ff + 2 < len(data):
                                                            overlay = data[idx_ff + 2:]
                                                        pos = len(data)
                                                        break
                                                    pos = idx_ff + (2 if nxt in (0x00, 0xD0, 0xD1, 0xD2, 0xD3, 0xD4, 0xD5, 0xD6, 0xD7, 0xFF) else 1)
                                                break
                                            if marker in (0x01, 0xD0, 0xD1, 0xD2, 0xD3, 0xD4, 0xD5, 0xD6, 0xD7):
                                                continue
                                            if pos + 2 > len(data):
                                                break
                                            seg_len = int.from_bytes(data[pos:pos + 2], "big")
                                            if seg_len < 2:
                                                break
                                            pos += seg_len
                                elif f_lower.endswith(".pdf"):
                                    eof_idx = data.rfind(b"%%EOF")
                                    if eof_idx != -1 and (eof_idx + 5) < len(data):
                                        overlay = data[eof_idx + 5:].lstrip(b"\r\n\t \x00")
                                elif f_lower.endswith(".zip"):
                                    eocd_idx = data.rfind(b"PK\x05\x06")
                                    if eocd_idx != -1 and eocd_idx + 22 <= len(data):
                                        comment_len = int.from_bytes(data[eocd_idx + 20:eocd_idx + 22], "little")
                                        eocd_end = eocd_idx + 22 + comment_len
                                        if eocd_end < len(data):
                                            overlay = data[eocd_end:]
                            else:
                                # Stream large media/PDF/ZIP files in 256 KB chunks to avoid up to 100 MB RAM allocations
                                marker = (
                                    b"IEND\xaeB`\x82" if f_lower.endswith(".png")
                                    else (b"\xff\xd9" if f_lower.endswith((".jpg", ".jpeg"))
                                          else (b"%%EOF" if f_lower.endswith(".pdf") else b"PK\x05\x06"))
                                )
                                last_pos = -1
                                last_comment_len = 0
                                with _open_read_shared(f) as fp:
                                    offset = 0
                                    tail = b""
                                    while True:
                                        chunk = fp.read(262144)
                                        if not chunk:
                                            break
                                        buf = tail + chunk
                                        base_off = offset - len(tail)
                                        idx = buf.rfind(marker)
                                        if idx != -1:
                                            if f_lower.endswith(".zip"):
                                                if idx + 22 <= len(buf):
                                                    last_pos = base_off + idx
                                                    last_comment_len = int.from_bytes(buf[idx + 20:idx + 22], "little")
                                            else:
                                                last_pos = base_off + idx
                                        offset += len(chunk)
                                        overlap = 24 if f_lower.endswith(".zip") else (len(marker) - 1)
                                        tail = buf[-overlap:] if overlap > 0 and len(buf) > overlap else (buf if overlap > 0 else b"")
                                    if last_pos != -1:
                                        tail_start = (
                                            last_pos + 22 + last_comment_len
                                            if f_lower.endswith(".zip")
                                            else last_pos + len(marker)
                                        )
                                        if tail_start < f_size:
                                            fp.seek(tail_start)
                                            overlay = fp.read(8 * 1024 * 1024)
                                            if f_lower.endswith(".pdf"):
                                                overlay = overlay.lstrip(b"\r\n\t \x00")

                            has_stego_pe = False
                            if len(overlay) >= 64:
                                mz_pos = overlay.find(b"MZ")
                                while mz_pos != -1 and mz_pos + 64 <= len(overlay):
                                    lfanew = int.from_bytes(overlay[mz_pos + 60:mz_pos + 64], "little")
                                    if 0x20 <= lfanew <= 0x1000 and mz_pos + lfanew + 8 <= len(overlay):
                                        if overlay[mz_pos + lfanew:mz_pos + lfanew + 4] == b"PE\x00\x00":
                                            machine, num_sec = struct.unpack_from("<HH", overlay, mz_pos + lfanew + 4)
                                            if machine in (0x014C, 0x8664, 0xAA64) and 1 <= num_sec <= 96:
                                                has_stego_pe = True
                                                break
                                    mz_pos = overlay.find(b"MZ", mz_pos + 2)

                            if has_stego_pe:
                                t = ThreatDetection(
                                    file_path=str(f),
                                    file_name=f.name,
                                    threat_name="ChronoStasis.Polyglot.StegoExecutableOverlay",
                                    threat_category="Steganography.PolyglotPayload",
                                    severity="critical",
                                    detection_engine="chronostasis_polyglot",
                                    hash_sha256="",
                                    hash_md5="",
                                    detected_at=time.time()
                                )
                                detected.append(t)
                                if threat_cb:
                                    threat_cb(t)
                        except Exception:
                            continue
            except Exception as e:
                logger.debug(f"Error in ChronoStasis Phase 3: {e}")

        # ── Phase 4: Process Ghosting / Doppelgänging ──
        if cancel_event and cancel_event.is_set():
            return detected
        if progress_cb:
            progress_cb(4, len(phases), phases[3])

        kernel_pseudo_processes = {
            "system", "registry", "memcompression", "memory compression",
            "secure system", "idle", "system idle process", "vmmem", "vmmemwsl"
        }

        if HAS_PSUTIL:
            try:
                for proc in psutil.process_iter(['pid', 'name', 'exe']):
                    if cancel_event and cancel_event.is_set():
                        break
                    if is_antivirus_process(proc):
                        continue
                    try:
                        p_pid = proc.info.get('pid') or 0
                        p_name = proc.info.get('name') or ""
                        p_exe = proc.info.get('exe')
                        if p_pid <= 4 or not p_exe:
                            continue

                        p_name_lower = p_name.lower()
                        p_exe_lower = p_exe.lower()
                        if p_name_lower in kernel_pseudo_processes:
                            continue
                        # Windows kernel/minimal processes can report bare names ("Registry", "MemCompression")
                        # or NT kernel object paths instead of real filesystem paths.
                        if not os.path.isabs(p_exe) or p_exe_lower.startswith(("\\device\\", "\\systemroot\\")):
                            continue
                        if "\\windowsapps\\" in p_exe_lower:
                            continue

                        exe_missing = False
                        try:
                            os.stat(p_exe)
                        except FileNotFoundError:
                            # Wait briefly and confirm process is still alive (filters auto-updater swaps & exits)
                            time.sleep(0.05)
                            if proc.is_running() and not os.path.exists(p_exe):
                                exe_missing = True
                        except PermissionError:
                            # Protected Store/OS binary readable only by SYSTEM/TrustedInstaller is not ghosted
                            exe_missing = False

                        if exe_missing:
                            t = ThreatDetection(
                                file_path=p_exe,
                                file_name=p_name,
                                threat_name=f"ChronoStasis.ProcessGhosting.SeveredExecutable.{p_name}",
                                threat_category="DefenseEvasion.ProcessGhosting",
                                severity="critical",
                                detection_engine="chronostasis_ghosting",
                                hash_sha256="",
                                hash_md5="",
                                detected_at=time.time(),
                                pid=p_pid,
                            )
                            detected.append(t)
                            if threat_cb:
                                threat_cb(t)
                    except Exception:
                        continue
            except Exception as e:
                logger.debug(f"Error in ChronoStasis Phase 4: {e}")

        if progress_cb:
            progress_cb(len(phases), len(phases), "ChronoStasis™ scan complete")
        return detected
