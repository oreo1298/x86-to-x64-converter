"""WinPE / Windows volume for the offline stage: LocalVolume plus 8.3 short names (D-005).

NTFS gives a renamed entry a freshly generated short name in its new directory (or none,
if 8.3 generation is off on the volume). The executor sets the original one back for
carried entries and for everything rollback moves home. Reading uses FindFirstFileW
(cAlternateFileName is empty when there's no short name). Writing uses SetFileShortNameW,
which needs SeRestorePrivilege and a handle opened for GENERIC_WRITE | DELETE
(FILE_FLAG_BACKUP_SEMANTICS for directories).
"""
# UNTESTED-ON-WINDOWS: whole module (TR-003)
from __future__ import annotations

import ctypes
import struct
import sys
from ctypes import wintypes
from typing import Optional

from x2x.stage.volume import LocalVolume, VolumeError

if sys.platform == "win32":
    _k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _adv = ctypes.WinDLL("advapi32", use_last_error=True)

    class _FIND_DATA(ctypes.Structure):
        _fields_ = [("dwFileAttributes", wintypes.DWORD), ("ftCreationTime", wintypes.FILETIME),
                    ("ftLastAccessTime", wintypes.FILETIME), ("ftLastWriteTime", wintypes.FILETIME),
                    ("nFileSizeHigh", wintypes.DWORD), ("nFileSizeLow", wintypes.DWORD),
                    ("dwReserved0", wintypes.DWORD), ("dwReserved1", wintypes.DWORD),
                    ("cFileName", wintypes.WCHAR * 260), ("cAlternateFileName", wintypes.WCHAR * 14)]

    _k32.FindFirstFileW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(_FIND_DATA)]
    _k32.FindFirstFileW.restype = wintypes.HANDLE
    _k32.FindClose.argtypes = [wintypes.HANDLE]
    _k32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
                                 wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    _k32.CreateFileW.restype = wintypes.HANDLE
    _k32.SetFileShortNameW.argtypes = [wintypes.HANDLE, wintypes.LPCWSTR]
    _k32.CloseHandle.argtypes = [wintypes.HANDLE]
    _k32.GetCurrentProcess.restype = wintypes.HANDLE
    _adv.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
    _adv.LookupPrivilegeValueW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, ctypes.c_void_p]
    _adv.AdjustTokenPrivileges.argtypes = [wintypes.HANDLE, wintypes.BOOL, ctypes.c_void_p, wintypes.DWORD,
                                           ctypes.c_void_p, ctypes.c_void_p]

INVALID_HANDLE = ctypes.c_void_p(-1).value
GENERIC_WRITE, DELETE = 0x40000000, 0x00010000
SHARE_ALL = 0x7
OPEN_EXISTING = 3
FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000


def _enable(privilege: str) -> None:
    tok = wintypes.HANDLE()
    if not _adv.OpenProcessToken(_k32.GetCurrentProcess(), 0x0020 | 0x0008, ctypes.byref(tok)):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        luid = (ctypes.c_uint32 * 2)()
        if not _adv.LookupPrivilegeValueW(None, privilege, luid):
            raise ctypes.WinError(ctypes.get_last_error())
        buf = ctypes.create_string_buffer(struct.pack("<IIII", 1, luid[0], luid[1], 2))   # SE_PRIVILEGE_ENABLED
        _adv.AdjustTokenPrivileges(tok, False, buf, 0, None, None)
        err = ctypes.get_last_error()
        if err:                                  # ERROR_NOT_ALL_ASSIGNED: not running elevated / as SYSTEM
            raise OSError(err, f"{privilege}: {ctypes.FormatError(err)}")
    finally:
        _k32.CloseHandle(tok)


class WindowsVolume(LocalVolume):
    supports_short_names = True

    def __init__(self, root: str, *, name: Optional[str] = None):
        if sys.platform != "win32":
            raise VolumeError("WindowsVolume needs Windows (WinPE)")
        super().__init__(root, name=name)
        _enable("SeRestorePrivilege")
        _enable("SeBackupPrivilege")

    def get_short_name(self, rel: str) -> Optional[str]:
        fd = _FIND_DATA()
        h = _k32.FindFirstFileW(self.path(rel), ctypes.byref(fd))
        if h == INVALID_HANDLE or h is None:
            raise VolumeError(f"{rel}: {ctypes.FormatError(ctypes.get_last_error())}")
        _k32.FindClose(h)
        return fd.cAlternateFileName or None

    def set_short_name(self, rel: str, short: str) -> None:
        h = _k32.CreateFileW(self.path(rel), GENERIC_WRITE | DELETE, SHARE_ALL, None, OPEN_EXISTING,
                             FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, None)
        if h == INVALID_HANDLE or h is None:
            raise VolumeError(f"{rel}: open for SetFileShortNameW: {ctypes.FormatError(ctypes.get_last_error())}")
        try:
            if not _k32.SetFileShortNameW(h, short):
                err = ctypes.get_last_error()
                raise VolumeError(f"{rel}: SetFileShortNameW({short}): {ctypes.FormatError(err)}")
        finally:
            _k32.CloseHandle(h)
