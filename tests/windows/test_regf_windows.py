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
    adv.RegLoadKeyW.argtypes = [HKEY, wintypes.LPCWSTR, wintypes.LPCWSTR]
    adv.RegSaveKeyExW.argtypes = [HKEY, wintypes.LPCWSTR, ctypes.c_void_p, wintypes.DWORD]
    adv.RegUnLoadKeyW.argtypes = [HKEY, wintypes.LPCWSTR]
    adv.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
    adv.LookupPrivilegeValueW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, ctypes.c_void_p]
    adv.AdjustTokenPrivileges.argtypes = [wintypes.HANDLE, wintypes.BOOL, ctypes.c_void_p, wintypes.DWORD, ctypes.c_void_p, ctypes.c_void_p]
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.GetCurrentProcess.restype = wintypes.HANDLE
KEY_ALL_ACCESS = 0xF003F
HKLM = ctypes.c_void_p(0x80000002)


def _chk(rc, what):
    if rc:
        raise OSError(rc, f"{what} failed: {ctypes.FormatError(rc)}")


def load_app(path):
    hk = HKEY()
    _chk(adv.RegLoadAppKeyW(path, ctypes.byref(hk), KEY_ALL_ACCESS, 0, 0), "RegLoadAppKeyW")
    return hk


def enable_privilege(name):
    tok = wintypes.HANDLE()
    if not adv.OpenProcessToken(k32.GetCurrentProcess(), 0x0020 | 0x0008, ctypes.byref(tok)):  # ADJUST_PRIVILEGES | QUERY
        raise ctypes.WinError(ctypes.get_last_error())
    luid = (ctypes.c_uint32 * 2)()
    if not adv.LookupPrivilegeValueW(None, name, luid):
        raise ctypes.WinError(ctypes.get_last_error())
    tp = struct.pack("<III", 1, luid[0], luid[1]) + struct.pack("<I", 2)  # SE_PRIVILEGE_ENABLED
    buf = ctypes.create_string_buffer(tp)
    adv.AdjustTokenPrivileges(tok, False, buf, 0, None, None)
    err = ctypes.get_last_error()
    if err:
        raise OSError(err, f"AdjustTokenPrivileges({name}): {ctypes.FormatError(err)}")


class loaded_hive:
    """Load a hive under HKLM\\<name> with RegLoadKey (multi-descriptor hives; RegLoadAppKey
    accepts only hives whose keys all share one security descriptor)."""

    def __init__(self, path):
        self.path = path
        self.name = f"X2X_TEST_{os.getpid()}_{abs(hash(path)) % 100000}"
        self.hk = None

    def __enter__(self):
        enable_privilege("SeRestorePrivilege")
        enable_privilege("SeBackupPrivilege")
        _chk(adv.RegLoadKeyW(HKLM, self.name, self.path), "RegLoadKeyW")
        hk = HKEY()
        _chk(adv.RegOpenKeyExW(HKLM, self.name, 0, KEY_ALL_ACCESS, ctypes.byref(hk)), "RegOpenKeyExW(root)")
        self.hk = hk
        return hk

    def __exit__(self, *exc):
        if self.hk:
            adv.RegCloseKey(self.hk)
        adv.RegUnLoadKeyW(HKLM, self.name)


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
    from tests.hivesample import build
    data = build()
    p = tmp_path / "ours.hiv"
    p.write_bytes(data)
    with loaded_hive(str(p)) as hk:
        win = dump(hk)
    mine = ours(data)
    assert set(win) == set(mine)
    diffs = []
    for k in sorted(mine):
        wv, mv = win[k]["values"], mine[k]["values"]
        for vn in sorted(set(wv) | set(mv)):
            if wv.get(vn) != mv.get(vn):
                diffs.append((k, vn, "missing in Windows' view (self-healed away?)" if vn not in wv else
                              f"Windows: type {wv[vn][0]} len {len(wv[vn][1])}; ours: type {mv.get(vn, (None, b''))[0]} len {len(mv.get(vn, (None, b''))[1])}"))
        if win[k]["class"] != mine[k]["class"]:
            diffs.append((k, "(class)", f"{win[k]['class']!r} != {mine[k]['class']!r}"))
    print("edge1 per Windows:", len(win["Values"]["values"].get("edge1", (0, b""))[1]), "bytes")
    assert not diffs, diffs[:10]


def test_windows_loads_our_rewritten_minor3_hive(tmp_path):
    from tests.hivesample import build
    data = build(minor=3)
    p = tmp_path / "ours3.hiv"
    p.write_bytes(data)
    with loaded_hive(str(p)) as hk:
        win = dump(hk)
    assert win == ours(data)


def test_app_hive_single_descriptor(tmp_path):
    """RegLoadAppKey path (single descriptor), as x2x uses for scratch hives."""
    from tests.hivesample import TS
    from x2x.hive.regf import write_hive
    from x2x.hive.secdesc import DEFAULT_KEY_SD
    from x2x.hive.tree import from_dict
    data = write_hive(from_dict("ROOT", {"sd": DEFAULT_KEY_SD, "keys": {"A": {"values": {"v": (4, b"\x01\0\0\0")}}}},
                                timestamp=TS), minor=5, timestamp=TS)
    p = tmp_path / "app.hiv"
    p.write_bytes(data)
    hk = load_app(str(p))
    try:
        assert dump(hk) == ours(data)
    finally:
        adv.RegCloseKey(hk)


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
        enable_privilege("SeBackupPrivilege")
        latest = tmp_path / "win-latest.hiv"
        _chk(adv.RegSaveKeyExW(hk, str(latest), None, 2), "RegSaveKeyExW(REG_LATEST_FORMAT)")
    finally:
        adv.RegCloseKey(hk)
    h = Hive.open(str(p))
    hl = Hive.open(str(latest))
    print("RegSaveKeyEx(REG_LATEST_FORMAT) wrote version", hl.base.major, hl.base.minor)
    # Record how Windows lays out big data (segment cell sizes), for DESIGN.md section 14.
    k = hl.key("Control\\Lsa\\JD")
    assert len(k.value("edge1").data) == 16345 and k.value("big").data == bytes(range(256)) * 100
    h_ = h
    h = hl
    for vn in ("big", "edge1"):
        vk = h.cell(k.value_offsets()[[v.name for v in k.values()].index(vn)])
        size, doff = struct.unpack_from("<II", vk, 4)
        db = h.cell(doff)
        if bytes(db[:2]) == b"db":
            n, lst = struct.unpack_from("<HI", db, 2)
            segs = struct.unpack_from(f"<{n}I", h.cell(lst), 0)
            print(f"windows big data {vn}: {size} bytes, {n} segments, cell data sizes", [len(h.cell(sg)) for sg in segs])
    h = h_
    for name, cls in (("JD", "c2e4a6f0"), ("Skew1", "8be1e2f1"), ("GBG", "0a2b3c4d"), ("Data", "deadbeef")):
        k = h.key("Control\\Lsa\\" + name)
        assert k is not None and k.class_name == cls
        assert k.value("big").data == bytes(range(256)) * 100
        assert len(k.value("edge1").data) == 16345
    print("windows-written hive version:", h.base.major, h.base.minor, "files:", sorted(os.listdir(tmp_path)))
