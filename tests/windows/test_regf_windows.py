"""Windows is the arbiter: load hives we wrote with RegLoadAppKey and compare every
key, value (raw bytes) and class name; and read hives Windows wrote with our reader.
Runs only on Windows (GitHub windows-latest)."""
import ctypes
import os
import struct
import sys
from ctypes import wintypes

import pytest

pytestmark = [pytest.mark.windows, pytest.mark.skipif(sys.platform != "win32", reason="needs Windows")]

if sys.platform == "win32":
    adv = ctypes.WinDLL("advapi32", use_last_error=True)
    HKEY = ctypes.c_void_p
    adv.RegLoadAppKeyW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(HKEY), wintypes.DWORD, wintypes.DWORD, wintypes.DWORD]
    adv.RegOpenKeyExW.argtypes = [HKEY, wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(HKEY)]
    adv.RegCreateKeyExW.argtypes = [HKEY, wintypes.LPCWSTR, wintypes.DWORD, wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD,
                                    ctypes.c_void_p, ctypes.POINTER(HKEY), ctypes.POINTER(wintypes.DWORD)]
    adv.RegQueryInfoKeyW.argtypes = [HKEY, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p,
                                     ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.DWORD),
                                     ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.DWORD),
                                     ctypes.c_void_p, ctypes.c_void_p]
    adv.RegEnumKeyExW.argtypes = [HKEY, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p,
                                  ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
    adv.RegEnumValueW.argtypes = [HKEY, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p,
                                  ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD)]
    adv.RegSetValueExW.argtypes = [HKEY, wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_char_p, wintypes.DWORD]
    adv.RegFlushKey.argtypes = [HKEY]
    adv.RegCloseKey.argtypes = [HKEY]
KEY_ALL_ACCESS = 0xF003F


def _chk(rc, what):
    if rc:
        raise OSError(rc, f"{what} failed: {ctypes.FormatError(rc)}")


def load_app(path):
    hk = HKEY()
    _chk(adv.RegLoadAppKeyW(path, ctypes.byref(hk), KEY_ALL_ACCESS, 0, 0), "RegLoadAppKeyW")
    return hk


def info(hk):
    cls = ctypes.create_unicode_buffer(1024)
    ncls = wintypes.DWORD(1024)
    nsub, maxsub, maxcls, nval, maxvn, maxvd = (wintypes.DWORD() for _ in range(6))
    _chk(adv.RegQueryInfoKeyW(hk, cls, ctypes.byref(ncls), None, ctypes.byref(nsub), ctypes.byref(maxsub),
                              ctypes.byref(maxcls), ctypes.byref(nval), ctypes.byref(maxvn), ctypes.byref(maxvd), None, None),
         "RegQueryInfoKeyW")
    return cls.value[:ncls.value], nsub.value, nval.value, maxvn.value, maxvd.value


def dump(hk, path="", out=None):
    out = {} if out is None else out
    cls, nsub, nval, maxvn, maxvd = info(hk)
    vals = {}
    for i in range(nval):
        name = ctypes.create_unicode_buffer(maxvn + 2)
        nn = wintypes.DWORD(maxvn + 2)
        data = (ctypes.c_ubyte * (maxvd + 1))()
        nd = wintypes.DWORD(maxvd + 1)
        t = wintypes.DWORD()
        _chk(adv.RegEnumValueW(hk, i, name, ctypes.byref(nn), None, ctypes.byref(t), data, ctypes.byref(nd)), "RegEnumValueW")
        vals[name.value] = (t.value, bytes(data[:nd.value]))
    out[path] = {"class": cls or None, "values": vals}
    for i in range(nsub):
        name = ctypes.create_unicode_buffer(512)
        nn = wintypes.DWORD(512)
        _chk(adv.RegEnumKeyExW(hk, i, name, ctypes.byref(nn), None, None, None, None), "RegEnumKeyExW")
        sub = HKEY()
        _chk(adv.RegOpenKeyExW(hk, name.value, 0, KEY_ALL_ACCESS, ctypes.byref(sub)), "RegOpenKeyExW")
        try:
            dump(sub, (path + "\\" if path else "") + name.value, out)
        finally:
            adv.RegCloseKey(sub)
    return out


def ours(data):
    from x2x.hive.regf import Hive
    h = Hive(data)
    return {p: {"class": k.class_name, "values": {v.name: (v.type, v.data) for v in k.values()}} for p, k in h.walk()}


def test_windows_loads_our_hive(tmp_path):
    from tests.unit.test_regf import build
    data = build()
    p = tmp_path / "ours.hiv"
    p.write_bytes(data)
    hk = load_app(str(p))
    try:
        win = dump(hk)
    finally:
        adv.RegCloseKey(hk)
    mine = ours(data)
    assert set(win) == set(mine)
    diffs = [(k, win[k], mine[k]) for k in mine if win[k] != mine[k]]
    # Print the big-data edge case explicitly: settles the hivex disagreement.
    print("edge1 length per Windows:", len(win["Values"]["values"]["edge1"][1]))
    assert not diffs, diffs[:3]


def test_windows_loads_our_rewritten_minor3_hive(tmp_path):
    from tests.unit.test_regf import build
    data = build(minor=3)
    p = tmp_path / "ours3.hiv"
    p.write_bytes(data)
    hk = load_app(str(p))
    try:
        win = dump(hk)
    finally:
        adv.RegCloseKey(hk)
    assert win == ours(data)


def test_we_read_windows_written_hive(tmp_path):
    from x2x.hive.regf import Hive
    p = tmp_path / "win.hiv"
    hk = load_app(str(p))  # creates an empty hive
    try:
        for name, cls in (("JD", "c2e4a6f0"), ("Skew1", "8be1e2f1"), ("GBG", "0a2b3c4d"), ("Data", "deadbeef")):
            sub = HKEY()
            disp = wintypes.DWORD()
            _chk(adv.RegCreateKeyExW(hk, "Control\\Lsa\\" + name, 0, cls, 0, KEY_ALL_ACCESS, None,
                                     ctypes.byref(sub), ctypes.byref(disp)), "RegCreateKeyExW")
            big = bytes(range(256)) * 100
            _chk(adv.RegSetValueExW(sub, "big", 0, 3, big, len(big)), "RegSetValueExW")
            edge = b"\xBB" * 16345
            _chk(adv.RegSetValueExW(sub, "edge1", 0, 3, edge, len(edge)), "RegSetValueExW")
            adv.RegCloseKey(sub)
        _chk(adv.RegFlushKey(hk), "RegFlushKey")
    finally:
        adv.RegCloseKey(hk)
    h = Hive.open(str(p))
    for name, cls in (("JD", "c2e4a6f0"), ("Skew1", "8be1e2f1"), ("GBG", "0a2b3c4d"), ("Data", "deadbeef")):
        k = h.key("Control\\Lsa\\" + name)
        assert k is not None and k.class_name == cls
        assert k.value("big").data == bytes(range(256)) * 100
        assert len(k.value("edge1").data) == 16345
    print("windows-written hive version:", h.base.major, h.base.minor, "files:", sorted(os.listdir(tmp_path)))
