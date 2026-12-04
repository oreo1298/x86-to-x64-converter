"""Minimal PE version-resource reader (VS_VERSIONINFO -> StringFileInfo strings).

Pure Python, no Windows APIs, so it works the same in WinPE, live, and on Linux.
"""
from __future__ import annotations

import struct
from typing import Optional

RT_VERSION = 16


def _sections(b: bytes, pe: int):
    nsec = struct.unpack_from("<H", b, pe + 6)[0]
    opt_size = struct.unpack_from("<H", b, pe + 20)[0]
    st = pe + 24 + opt_size
    out = []
    for i in range(nsec):
        s = st + 40 * i
        if s + 40 > len(b):
            break
        vsize, va, rsize, raw = struct.unpack_from("<IIII", b, s + 8)
        out.append((va, max(vsize, rsize), raw))
    return out


def _rva(sections, rva: int) -> Optional[int]:
    for va, size, raw in sections:
        if va <= rva < va + size:
            return raw + rva - va
    return None


def version_strings(b: bytes) -> dict[str, str]:
    """Return {'CompanyName': ..., 'ProductName': ..., 'FileVersion': ..., ...} or {}."""
    try:
        if b[:2] != b"MZ":
            return {}
        pe = struct.unpack_from("<I", b, 0x3C)[0]
        if b[pe:pe + 4] != b"PE\0\0":
            return {}
        opt = pe + 24
        magic = struct.unpack_from("<H", b, opt)[0]
        dd = opt + (112 if magic == 0x20B else 96)
        rsrc_rva, rsrc_size = struct.unpack_from("<II", b, dd + 2 * 8)
        if not rsrc_rva:
            return {}
        secs = _sections(b, pe)
        base = _rva(secs, rsrc_rva)
        if base is None:
            return {}
        # level 1: type
        leaf = _find_leaf(b, base, base, [RT_VERSION, None, None])
        if leaf is None:
            return {}
        data_rva, size = struct.unpack_from("<II", b, leaf)
        off = _rva(secs, data_rva)
        if off is None:
            return {}
        return _parse_vs(b[off:off + size])
    except (struct.error, IndexError):
        return {}


def _find_leaf(b: bytes, base: int, d: int, path: list) -> Optional[int]:
    n_named, n_id = struct.unpack_from("<HH", b, d + 12)
    want = path[0]
    for i in range(n_named + n_id):
        e = d + 16 + 8 * i
        name, off = struct.unpack_from("<II", b, e)
        if want is not None and (name & 0x80000000 or name != want):
            continue
        if off & 0x80000000:
            if len(path) == 1:
                continue
            r = _find_leaf(b, base, base + (off & 0x7FFFFFFF), path[1:])
            if r is not None:
                return r
        else:
            return base + off
    return None


def _parse_vs(v: bytes) -> dict[str, str]:
    out: dict[str, str] = {}

    def node(p: int):
        ln, vlen, typ = struct.unpack_from("<HHH", v, p)
        k = p + 6
        e = v.find(b"\0\0", k)
        while e != -1 and (e - k) % 2:
            e = v.find(b"\0\0", e + 1)
        key = v[k:e].decode("utf-16-le", "replace")
        vp = (e + 2 + 3) & ~3
        return ln, vlen, typ, key, vp

    ln, vlen, typ, key, vp = node(0)
    if key != "VS_VERSION_INFO":
        return {}
    p = (vp + vlen + 3) & ~3
    end = ln
    while p + 6 < end:
        cln, cvlen, ctyp, ckey, cvp = node(p)
        if cln == 0:
            break
        if ckey == "StringFileInfo":
            q = cvp
            tln, _, _, _, tvp = node(q)  # first string table (lang/codepage)
            r = tvp
            tend = q + tln
            while r + 6 < tend:
                sln, svlen, styp, skey, svp = node(r)
                if sln == 0:
                    break
                val = v[svp:svp + svlen * 2].decode("utf-16-le", "replace").split("\0", 1)[0]
                out[skey] = val
                r = (r + sln + 3) & ~3
        p = (p + cln + 3) & ~3
    return out


def is_microsoft(vs: dict[str, str]) -> bool:
    c = vs.get("CompanyName", "").lower()
    return c.startswith("microsoft")
