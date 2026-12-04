"""Decoding/encoding registry value data."""
from __future__ import annotations

import struct
from typing import Optional

from x2x.hive.regf import REG_DWORD, REG_DWORD_BIG_ENDIAN, REG_EXPAND_SZ, REG_LINK, REG_MULTI_SZ, REG_QWORD, REG_SZ, Value


def sz(data: bytes) -> str:
    """REG_SZ/REG_EXPAND_SZ bytes -> str (stops at the first NUL, tolerates odd lengths)."""
    if len(data) % 2:
        data = data[:-1]
    s = data.decode("utf-16-le", "replace")
    return s.split("\0", 1)[0]


def multi(data: bytes) -> list[str]:
    if len(data) % 2:
        data = data[:-1]
    s = data.decode("utf-16-le", "replace")
    items = s.split("\0")
    while items and items[-1] == "":
        items.pop()
    return items


def enc_sz(s: str) -> bytes:
    return (s + "\0").encode("utf-16-le")


def enc_multi(items: list[str]) -> bytes:
    return ("".join(i + "\0" for i in items) + "\0").encode("utf-16-le")


def dword(data: bytes) -> Optional[int]:
    if len(data) < 4:
        return None
    return struct.unpack_from("<I", data)[0]


def as_python(v: Value):
    """Value -> natural Python type (str, list[str], int, bytes)."""
    if v.type in (REG_SZ, REG_EXPAND_SZ, REG_LINK):
        return sz(v.data)
    if v.type == REG_MULTI_SZ:
        return multi(v.data)
    if v.type == REG_DWORD:
        return dword(v.data)
    if v.type == REG_DWORD_BIG_ENDIAN and len(v.data) >= 4:
        return struct.unpack_from(">I", v.data)[0]
    if v.type == REG_QWORD and len(v.data) >= 8:
        return struct.unpack_from("<Q", v.data)[0]
    return v.data


def get(key, name: str, default=None):
    """Convenience: decoded value of `name` under a reader Key (or None key)."""
    if key is None:
        return default
    v = key.value(name)
    return default if v is None else as_python(v)
