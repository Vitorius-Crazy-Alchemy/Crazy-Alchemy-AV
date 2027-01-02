"""
Crazy Alchemy - Windows 11 Taskbar Integration
Uses native Win32 COM ITaskbarList3, SHGetPropertyStoreForWindow, and AppUserModelID
to display native taskbar progress, unify taskbar grouping, and enable pinning.
"""

import sys
import ctypes
import logging
from typing import Optional

logger = logging.getLogger('vitorius.win.taskbar')

# Flags for ITaskbarList3::SetProgressState
TBPF_NOPROGRESS = 0x00000000
TBPF_INDETERMINATE = 0x00000001
TBPF_NORMAL = 0x00000002        # Green progress bar
TBPF_ERROR = 0x00000004         # Red progress bar
TBPF_PAUSED = 0x00000008        # Yellow progress bar

APP_USER_MODEL_ID = "CrazyAlchemy27.SecuritySuite.1.0.1"


def set_app_user_model_id():
    """Sets explicit AppUserModelID so Windows 11 taskbar groups the app and pins correctly."""
    if sys.platform != "win32":
        return
    try:
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(APP_USER_MODEL_ID)
        logger.info(f"Registered AppUserModelID: {APP_USER_MODEL_ID}")
    except (AttributeError, OSError) as e:
        logger.debug(f"Could not set AppUserModelID: {e}")


def set_window_app_user_model_properties(
    hwnd: Optional[int],
    app_id: str = APP_USER_MODEL_ID,
    relaunch_command: str = "",
    display_name: str = "Crazy Alchemy",
    icon_resource: str = "",
) -> bool:
    """
    Sets System.AppUserModel.* properties directly on a window HWND via IPropertyStore
    so Windows 11 taskbar 'Pin to taskbar' binds cleanly to CrazyAlchemy.exe and its icon.
    """
    if sys.platform != "win32" or not hwnd:
        return False

    try:
        from ctypes import wintypes

        class GUID(ctypes.Structure):
            _fields_ = [
                ("Data1", wintypes.DWORD),
                ("Data2", wintypes.WORD),
                ("Data3", wintypes.WORD),
                ("Data4", ctypes.c_ubyte * 8),
            ]

        class PROPERTYKEY(ctypes.Structure):
            _fields_ = [
                ("fmtid", GUID),
                ("pid", wintypes.DWORD),
            ]

        class PROPVARIANT(ctypes.Structure):
            _fields_ = [
                ("vt", wintypes.WORD),
                ("wReserved1", wintypes.WORD),
                ("wReserved2", wintypes.WORD),
                ("wReserved3", wintypes.WORD),
                ("pwszVal", ctypes.c_void_p),
                ("pad", ctypes.c_void_p),
            ]

        class IPropertyStoreVtbl(ctypes.Structure):
            _fields_ = [
                ("QueryInterface", ctypes.c_void_p),
                ("AddRef", ctypes.c_void_p),
                ("Release", ctypes.WINFUNCTYPE(ctypes.c_ulong, ctypes.c_void_p)),
                ("GetCount", ctypes.c_void_p),
                ("GetAt", ctypes.c_void_p),
                ("GetValue", ctypes.c_void_p),
                ("SetValue", ctypes.WINFUNCTYPE(ctypes.HRESULT, ctypes.c_void_p, ctypes.POINTER(PROPERTYKEY), ctypes.POINTER(PROPVARIANT))),
                ("Commit", ctypes.WINFUNCTYPE(ctypes.HRESULT, ctypes.c_void_p)),
            ]

        class IPropertyStore(ctypes.Structure):
            _fields_ = [("lpVtbl", ctypes.POINTER(IPropertyStoreVtbl))]

        ole32 = ctypes.windll.ole32
        shell32 = ctypes.windll.shell32

        ole32.CoTaskMemAlloc.argtypes = [ctypes.c_size_t]
        ole32.CoTaskMemAlloc.restype = ctypes.c_void_p
        ole32.PropVariantClear.argtypes = [ctypes.POINTER(PROPVARIANT)]
        ole32.PropVariantClear.restype = ctypes.HRESULT

        def make_guid(s: str) -> GUID:
            g = GUID()
            ole32.CLSIDFromString(ctypes.c_wchar_p(s), ctypes.byref(g))
            return g

        iid_ps = make_guid("{886D8EEB-8CF2-4446-8D02-CDBA1DBDCF99}")
        fmtid_aumid = make_guid("{9F4C2855-9F79-4B39-A8D0-E1D42DE1D5F3}")

        shell32.SHGetPropertyStoreForWindow.argtypes = [
            wintypes.HWND,
            ctypes.POINTER(GUID),
            ctypes.POINTER(ctypes.POINTER(IPropertyStore)),
        ]
        shell32.SHGetPropertyStoreForWindow.restype = ctypes.HRESULT

        p_ps = ctypes.POINTER(IPropertyStore)()
        hr = shell32.SHGetPropertyStoreForWindow(wintypes.HWND(int(hwnd)), ctypes.byref(iid_ps), ctypes.byref(p_ps))
        if hr != 0 or not p_ps:
            return False

        try:
            def _set_str_prop(pid: int, val: str):
                if not val:
                    return
                pkey = PROPERTYKEY(fmtid_aumid, pid)
                encoded = (val + "\0").encode("utf-16-le")
                mem = ole32.CoTaskMemAlloc(len(encoded))
                if not mem:
                    return
                ctypes.memmove(mem, encoded, len(encoded))
                pv = PROPVARIANT()
                pv.vt = 31  # VT_LPWSTR
                pv.pwszVal = mem
                try:
                    p_ps.contents.lpVtbl.contents.SetValue(p_ps, ctypes.byref(pkey), ctypes.byref(pv))
                finally:
                    ole32.PropVariantClear(ctypes.byref(pv))

            _set_str_prop(5, app_id)              # PKEY_AppUserModel_ID
            _set_str_prop(2, relaunch_command)    # PKEY_AppUserModel_RelaunchCommand
            _set_str_prop(4, display_name)        # PKEY_AppUserModel_RelaunchDisplayNameResource
            _set_str_prop(3, icon_resource)       # PKEY_AppUserModel_RelaunchIconResource
            p_ps.contents.lpVtbl.contents.Commit(p_ps)
            return True
        finally:
            p_ps.contents.lpVtbl.contents.Release(p_ps)
    except Exception as e:
        logger.debug(f"Window AppUserModel property setup notice: {e}")
        return False


class WindowsTaskbarProgress:
    """Controls the native Windows 11 Taskbar progress bar and overlay states via ITaskbarList3."""

    def __init__(self, hwnd: Optional[int] = None):
        self.hwnd = hwnd
        self._taskbar = None
        self._last_state: Optional[int] = None
        self._last_progress: Optional[tuple] = None
        self._init_taskbar()

    def _init_taskbar(self):
        if sys.platform != "win32":
            return

        try:
            from ctypes import wintypes

            class GUID(ctypes.Structure):
                _fields_ = [
                    ("Data1", wintypes.DWORD),
                    ("Data2", wintypes.WORD),
                    ("Data3", wintypes.WORD),
                    ("Data4", ctypes.c_ubyte * 8)
                ]

            def str_to_guid(guid_str: str) -> GUID:
                guid = GUID()
                ctypes.windll.ole32.CLSIDFromString(ctypes.c_wchar_p(guid_str), ctypes.byref(guid))
                return guid

            # CLSID_TaskbarList = {56FDF344-FD6D-11d0-958A-006097C9A090}
            # IID_ITaskbarList3 = {EA1AFB91-9E28-4B86-90E9-9E9F8A5EEFAF}
            CLSID_TaskbarList = str_to_guid("{56FDF344-FD6D-11d0-958A-006097C9A090}")
            IID_ITaskbarList3 = str_to_guid("{EA1AFB91-9E28-4B86-90E9-9E9F8A5EEFAF}")

            class ITaskbarList3Vtbl(ctypes.Structure):
                _fields_ = [
                    # IUnknown
                    ("QueryInterface", ctypes.c_void_p),
                    ("AddRef", ctypes.c_void_p),
                    ("Release", ctypes.c_void_p),
                    # ITaskbarList
                    ("HrInit", ctypes.WINFUNCTYPE(ctypes.HRESULT, ctypes.c_void_p)),
                    ("AddTab", ctypes.c_void_p),
                    ("DeleteTab", ctypes.c_void_p),
                    ("ActivateTab", ctypes.c_void_p),
                    ("SetActiveAlt", ctypes.c_void_p),
                    # ITaskbarList2
                    ("MarkFullscreenWindow", ctypes.c_void_p),
                    # ITaskbarList3
                    ("SetProgressValue", ctypes.WINFUNCTYPE(ctypes.HRESULT, ctypes.c_void_p, wintypes.HWND, ctypes.c_uint64, ctypes.c_uint64)),
                    ("SetProgressState", ctypes.WINFUNCTYPE(ctypes.HRESULT, ctypes.c_void_p, wintypes.HWND, ctypes.c_int)),
                    ("RegisterTab", ctypes.c_void_p),
                    ("UnregisterTab", ctypes.c_void_p),
                    ("SetTabOrder", ctypes.c_void_p),
                    ("SetTabActive", ctypes.c_void_p),
                    ("ThumbBarAddButtons", ctypes.c_void_p),
                    ("ThumbBarUpdateButtons", ctypes.c_void_p),
                    ("ThumbBarSetImageList", ctypes.c_void_p),
                    ("SetOverlayIcon", ctypes.c_void_p),
                    ("SetThumbnailTooltip", ctypes.c_void_p),
                    ("SetThumbnailClip", ctypes.c_void_p),
                ]

            class ITaskbarList3(ctypes.Structure):
                _fields_ = [("lpVtbl", ctypes.POINTER(ITaskbarList3Vtbl))]

            ctypes.windll.ole32.CoInitialize(None)
            p_taskbar = ctypes.POINTER(ITaskbarList3)()
            hr = ctypes.windll.ole32.CoCreateInstance(
                ctypes.byref(CLSID_TaskbarList),
                None,
                1,  # CLSCTX_INPROC_SERVER
                ctypes.byref(IID_ITaskbarList3),
                ctypes.byref(p_taskbar)
            )

            if hr == 0 and p_taskbar:
                p_taskbar.contents.lpVtbl.contents.HrInit(p_taskbar)
                self._taskbar = p_taskbar
                logger.info("Native Windows 11 ITaskbarList3 COM interface armed successfully.")
        except Exception as e:
            logger.debug(f"Could not initialize Windows Taskbar COM interface: {e}")
            self._taskbar = None

    def set_hwnd(self, hwnd: Optional[int]):
        """Sets target window handle (HWND)."""
        self.hwnd = int(hwnd) if hwnd else None

    def set_progress(self, current: int, total: int = 100):
        """Update native Windows 11 taskbar progress value and bar state without redundant COM calls."""
        if not self.hwnd or not self._taskbar or total <= 0:
            return
        clamped = max(0, min(int(current), int(total)))
        prog_key = (clamped, int(total))
        if prog_key == self._last_progress:
            return
        try:
            # Preserve TBPF_ERROR state if a threat was already detected during the active scan
            if self._last_state not in (TBPF_NORMAL, TBPF_ERROR):
                self._taskbar.contents.lpVtbl.contents.SetProgressState(self._taskbar, self.hwnd, TBPF_NORMAL)
                self._last_state = TBPF_NORMAL
            self._taskbar.contents.lpVtbl.contents.SetProgressValue(self._taskbar, self.hwnd, clamped, int(total))
            self._last_progress = prog_key
        except Exception as e:
            logger.debug(f"Taskbar progress error: {e}")

    def set_state(self, state_flag: int):
        """Set taskbar progress state: TBPF_NORMAL, TBPF_ERROR, TBPF_PAUSED, TBPF_NOPROGRESS."""
        if not self.hwnd or not self._taskbar:
            return
        if state_flag == self._last_state:
            return
        try:
            self._taskbar.contents.lpVtbl.contents.SetProgressState(self._taskbar, self.hwnd, state_flag)
            self._last_state = state_flag
            if state_flag == TBPF_NOPROGRESS:
                self._last_progress = None
        except Exception as e:
            logger.debug(f"Taskbar state error: {e}")

    def clear(self):
        """Clears taskbar progress."""
        self.set_state(TBPF_NOPROGRESS)
