"""Windows hive-writer diagnostics (run by .github/workflows/windows.yml, never fails the job).

Writes many hive variants with x2x's writer, plus hives written by Windows itself, tries
RegLoadAppKeyW on each, and records the result. All files land in OUT (uploaded as an
artifact) so a single CI run localizes any incompatibility down to a field.

    python tests/windows/hive_diag.py OUTDIR
"""
from __future__ import annotations

import ctypes
import json
import os
import shutil
import struct
import sys
import time
import traceback
import types
from ctypes import wintypes

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from x2x.hive import regf  # noqa: E402
from x2x.hive.regf import Hive, REG_BINARY, REG_DWORD, REG_SZ, write_hive  # noqa: E402
from x2x.hive.secdesc import DEFAULT_KEY_SD  # noqa: E402
from x2x.hive.tree import from_dict, to_dict  # noqa: E402

HKEY = ctypes.c_void_p
if sys.platform != "win32":  # dry run elsewhere: build every variant, load nothing
    adv = types.SimpleNamespace(RegLoadAppKeyW=types.SimpleNamespace(), RegCreateKeyExW=types.SimpleNamespace(),
                                RegSetValueExW=types.SimpleNamespace(), RegFlushKey=types.SimpleNamespace(),
                                RegCloseKey=types.SimpleNamespace())
else:
    adv = ctypes.WinDLL("advapi32", use_last_error=True)
adv.RegLoadAppKeyW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(HKEY), wintypes.DWORD, wintypes.DWORD, wintypes.DWORD]
adv.RegCreateKeyExW.argtypes = [HKEY, wintypes.LPCWSTR, wintypes.DWORD, wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD,
                                ctypes.c_void_p, ctypes.POINTER(HKEY), ctypes.POINTER(wintypes.DWORD)]
adv.RegSetValueExW.argtypes = [HKEY, wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_char_p, wintypes.DWORD]
adv.RegFlushKey.argtypes = [HKEY]
adv.RegCloseKey.argtypes = [HKEY]
KEY_ALL_ACCESS = 0xF003F
TS = 0x01DB0000_00000000


def try_load(path: str) -> dict:
    if sys.platform != "win32":
        return {"rc": None, "msg": "dry run"}
    hk = HKEY()
    rc = adv.RegLoadAppKeyW(path, ctypes.byref(hk), KEY_ALL_ACCESS, 0, 0)
    if rc == 0:
        adv.RegCloseKey(hk)
    return {"rc": rc, "msg": ctypes.FormatError(rc) if rc else "ok"}


def read_retry(path: str) -> bytes:
    for _ in range(50):
        try:
            with open(path, "rb") as f:
                return f.read()
        except PermissionError:
            time.sleep(0.1)
    with open(path, "rb") as f:
        return f.read()


def win_hive(out: str, name: str, build) -> str:
    """Let Windows create a hive and populate it; return the path of a copy."""
    work = os.path.join(out, "_work_" + name)
    os.makedirs(work, exist_ok=True)
    p = os.path.join(work, name + ".hiv")
    if sys.platform != "win32":
        raise OSError("not Windows")
    hk = HKEY()
    rc = adv.RegLoadAppKeyW(p, ctypes.byref(hk), KEY_ALL_ACCESS, 0, 0)
    if rc:
        raise OSError(rc, "RegLoadAppKeyW(create)")
    try:
        build(hk)
        adv.RegFlushKey(hk)
    finally:
        adv.RegCloseKey(hk)
    time.sleep(0.5)
    dst = os.path.join(out, "win_" + name + ".hiv")
    with open(dst, "wb") as f:
        f.write(read_retry(p))
    for fn in os.listdir(work):
        if fn != name + ".hiv":
            try:
                shutil.copyfile(os.path.join(work, fn), os.path.join(out, "win_" + fn))
            except OSError:
                pass
    return dst


def create(hk, sub: str, cls=None) -> HKEY:
    h = HKEY()
    disp = wintypes.DWORD()
    rc = adv.RegCreateKeyExW(hk, sub, 0, cls, 0, KEY_ALL_ACCESS, None, ctypes.byref(h), ctypes.byref(disp))
    if rc:
        raise OSError(rc, "RegCreateKeyExW " + sub)
    return h


def setv(hk, name: str, typ: int, data: bytes) -> None:
    rc = adv.RegSetValueExW(hk, name, 0, typ, data, len(data))
    if rc:
        raise OSError(rc, "RegSetValueExW " + name)


def build_win_content(hk) -> None:
    a = create(hk, "A", "classA")
    setv(a, "v", REG_DWORD, struct.pack("<I", 1))
    setv(a, "s", REG_SZ, "hello\0".encode("utf-16-le"))
    adv.RegCloseKey(a)
    b = create(hk, "B")
    adv.RegCloseKey(b)


def ours(spec: dict, minor: int = 5, name: str = "ROOT") -> bytes:
    return write_hive(from_dict(name, spec, timestamp=TS), minor=minor, timestamp=TS)


def swap_base(bins_from: bytes, base_from: bytes) -> bytes:
    """Base block of one hive, bins of another; fix root offset, length, checksum."""
    src = regf.BaseBlock.parse(bins_from)
    b = bytearray(base_from[:4096])
    struct.pack_into("<I", b, 0x24, src.root_offset)
    struct.pack_into("<I", b, 0x28, src.hbins_size)
    struct.pack_into("<I", b, 0x1FC, regf.base_block_checksum(bytes(b)))
    return bytes(b) + bins_from[4096:4096 + src.hbins_size]


def main(out: str) -> int:
    os.makedirs(out, exist_ok=True)
    results: dict = {}
    files: dict[str, bytes] = {}

    def add(name: str, fn) -> None:
        try:
            files[name] = fn()
        except Exception:  # noqa: BLE001 - diagnostics: record and continue
            results[name] = {"build_error": traceback.format_exc()}

    sd = {"sd": DEFAULT_KEY_SD}
    add("ours_empty", lambda: ours(dict(sd)))
    add("ours_one_sub", lambda: ours({**sd, "keys": {"A": {}}}))
    add("ours_one_val", lambda: ours({**sd, "values": {"v": (REG_DWORD, struct.pack("<I", 1))}}))
    add("ours_sz_val", lambda: ours({**sd, "values": {"s": (REG_SZ, "hello\0".encode("utf-16-le"))}}))
    add("ours_empty_val", lambda: ours({**sd, "values": {"e": (REG_BINARY, b"")}}))
    add("ours_class", lambda: ours({**sd, "keys": {"A": {"class": "classA".encode("utf-16-le")}}}))
    add("ours_big", lambda: ours({**sd, "values": {"big": (REG_BINARY, bytes(range(256)) * 160)}}))
    add("ours_edge1", lambda: ours({**sd, "values": {"e1": (REG_BINARY, b"\xBB" * 16345)}}))
    add("ours_many", lambda: ours({**sd, "keys": {f"S{i:05d}": {} for i in range(1300)}}))
    add("ours_unicode", lambda: ours({**sd, "keys": {"Ünïcødé": {}, "日本語": {}}}))
    add("ours_minor3_empty", lambda: ours(dict(sd), minor=3))
    try:
        from tests.hivesample import SD2, build, sample_spec
        add("ours_full", lambda: build())
        add("ours_full_minor3", lambda: build(minor=3))
        full = sample_spec()
        # Bisection: drop each top-level child, keep each alone, each value of "Values" alone.
        for child in sorted(full["keys"]):
            tag = child.encode("ascii", "replace").decode().replace("?", "_").replace(" ", "_")
            add(f"bis_without_{tag}", lambda c=child: ours({**full, "keys": {k: v for k, v in full["keys"].items() if k != c}}))
            add(f"bis_only_{tag}", lambda c=child: ours({"sd": full["sd"], "keys": {c: full["keys"][c]}}))
        for vn, vv in sorted(full["keys"]["Values"]["values"].items()):
            add(f"bis_value_{vn or 'default'}", lambda vn=vn, vv=vv: ours({**sd, "keys": {"V": {"values": {vn: vv}}}}))
        add("bis_two_sds", lambda: ours({**sd, "keys": {"A": {"sd": SD2}}}))
        add("bis_sd2_root", lambda: ours({"sd": SD2}))
        add("bis_default_value", lambda: ours({**sd, "values": {"": (REG_SZ, "x\0".encode("utf-16-le"))}}))
        add("bis_file_name", lambda: write_hive(from_dict("ROOT", dict(sd), timestamp=TS), minor=5, timestamp=TS,
                                                 file_name="\\SystemRoot\\System32\\Config\\TEST"))
    except Exception:  # noqa: BLE001
        results["ours_full"] = {"build_error": traceback.format_exc()}

    # Hives Windows wrote.
    try:
        wempty = win_hive(out, "empty", lambda hk: None)
        wcont = win_hive(out, "content", build_win_content)
        wb_empty, wb_cont = read_retry(wempty), read_retry(wcont)
        results["win_empty"] = try_load(wempty)
        results["win_content"] = try_load(wcont)
        for nm, wb in (("empty", wb_empty), ("content", wb_cont)):
            def rewrite(wb=wb):
                h = Hive(wb, allow_dirty=True)
                return write_hive(h.root, minor=h.base.minor, timestamp=h.base.timestamp, template=h.base)
            add(f"rewrite_win_{nm}", rewrite)

            def rewrite_fresh_base(wb=wb):
                h = Hive(wb, allow_dirty=True)
                return write_hive(h.root, minor=h.base.minor, timestamp=h.base.timestamp)
            add(f"rewrite_win_{nm}_freshbase", rewrite_fresh_base)
            # Windows bins + our base block, and our bins + Windows base block.
            add(f"winbins_ourbase_{nm}", lambda wb=wb: swap_base(wb, ours(dict(sd))))
        add("ourbins_winbase_empty", lambda: swap_base(ours(dict(sd)), wb_empty))
        # Our tree, but the root SD taken from Windows' own empty hive.
        def ours_winsd():
            h = Hive(wb_empty, allow_dirty=True)
            return ours({"sd": h.root.sd})
        add("ours_empty_winsd", ours_winsd)
        def ours_winname():
            h = Hive(wb_empty, allow_dirty=True)
            return ours({"sd": h.root.sd}, name=h.root.name)
        add("ours_empty_winsd_winname", ours_winname)
        h = Hive(wb_cont, allow_dirty=True)
        results["_win_content_dump"] = {p: {"class": k.class_name, "flags": k.flags, "values": {v.name: [v.type, v.data.hex()] for v in k.values()}}
                                        for p, k in h.walk()}
        results["_win_base"] = {"seq": [h.base.seq1, h.base.seq2], "minor": h.base.minor, "root": h.base.root_offset,
                                "len": h.base.hbins_size, "root_name": h.root.name, "root_flags": h.root.flags,
                                "root_parent": h.root.parent_offset, "root_sd_hex": h.root.sd.hex()}
    except Exception:  # noqa: BLE001
        results["win_error"] = traceback.format_exc()

    for name, data in sorted(files.items()):
        p = os.path.join(out, name + ".hiv")
        with open(p, "wb") as f:
            f.write(data)
        r = try_load(p)
        if name in results:
            results[name].update(r)
        else:
            results[name] = r

    with open(os.path.join(out, "results.json"), "w") as f:
        json.dump(results, f, indent=1, sort_keys=True, default=str)
    for k in sorted(results):
        if not k.startswith("_"):
            v = results[k] if isinstance(results[k], dict) else {"msg": str(results[k]).strip().splitlines()[-1]}
            print(f"{k:32s} {v.get('rc', '-')!s:6s} {v.get('msg', '')} {('BUILD ERROR' if 'build_error' in v else '')}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "hivediag"))
