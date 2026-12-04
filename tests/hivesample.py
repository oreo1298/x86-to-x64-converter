"""The sample hive used by the regf tests and the Windows diagnostics (no pytest import)."""
import struct

from x2x.hive import regf
from x2x.hive.regf import REG_BINARY, REG_DWORD, REG_EXPAND_SZ, REG_MULTI_SZ, REG_QWORD, REG_SZ, write_hive
from x2x.hive.secdesc import Ace, DEFAULT_KEY_SD, KEY_ALL_ACCESS, build_sd
from x2x.hive.tree import from_dict

TS = 0x01DB0000_00000000
# A second, distinct descriptor (like the real Lsa\JD keys: SYSTEM + Administrators only).
# Administrators keep access so the Windows test can read the keys back.
SD2 = build_sd("S-1-5-18", "S-1-5-18", [Ace("S-1-5-18", KEY_ALL_ACCESS, 2), Ace("S-1-5-32-544", KEY_ALL_ACCESS, 2)])


def sz(s: str) -> bytes:
    return (s + "\0").encode("utf-16-le")


def multi(*items: str) -> bytes:
    return ("\0".join(items) + "\0\0").encode("utf-16-le")


def sample_spec():
    many = {f"Sub{i:05d}": {"values": {"N": (REG_DWORD, struct.pack("<I", i))}} for i in range(1300)}
    deep: dict = {}
    cur = deep
    for i in range(30):
        cur.setdefault("keys", {})[f"L{i}"] = {}
        cur = cur["keys"][f"L{i}"]
    cur["values"] = {"bottom": (REG_SZ, sz("yes"))}
    return {
        "sd": DEFAULT_KEY_SD,
        "keys": {
            "Microsoft": {"keys": {"Windows NT": {"keys": {"CurrentVersion": {"values": {
                "ProductName": (REG_SZ, sz("Windows 10 Pro")),
                "CurrentBuild": (REG_SZ, sz("19045")),
                "UBR": (REG_DWORD, struct.pack("<I", 5131)),
                "InstallTime": (REG_QWORD, struct.pack("<Q", 0x01D9ABCDEF012345)),
            }}}}}},
            "Lsa": {"keys": {n: {"class": c.encode("utf-16-le"), "sd": SD2}
                             for n, c in (("JD", "c2e4a6f0"), ("Skew1", "8be1e2f1"), ("GBG", "0a2b3c4d"), ("Data", "deadbeef"))}},
            "Ünïcødé Kéy": {"values": {"Ünïcødé": (REG_SZ, sz("latin-1 name"))}},
            "日本語キー": {"values": {"値": (REG_SZ, sz("utf-16 name")), "": (REG_SZ, sz("default"))}},
            "Values": {"values": {
                "empty": (REG_BINARY, b""),
                "three": (REG_BINARY, b"\x01\x02\x03"),
                "four": (REG_DWORD, b"\x04\x00\x00\x00"),
                "five": (REG_BINARY, b"12345"),
                "exp": (REG_EXPAND_SZ, sz("%ProgramFiles%\\Foo\\foo.exe")),
                "multi": (REG_MULTI_SZ, multi("a", "b", "C:\\PROGRA~1\\x")),
                "big": (REG_BINARY, bytes(range(256)) * 160),          # 40960 bytes -> db
                "edge": (REG_BINARY, b"\xAA" * regf.BIG_DATA_THRESHOLD),  # exactly at threshold: single cell
                "edge1": (REG_BINARY, b"\xBB" * (regf.BIG_DATA_THRESHOLD + 1)),
                "type99": (99, b"weird type"),
            }},
            "Many": {"keys": many},
            "Deep": deep,
            "case": {"keys": {"b": {}, "A": {}, "_x": {}, "a1": {}, "Z": {}}},
        },
    }


def build(minor=5):
    root = from_dict("ROOT", sample_spec(), timestamp=TS)
    return write_hive(root, minor=minor, timestamp=TS, file_name="\\SystemRoot\\System32\\Config\\TEST")
