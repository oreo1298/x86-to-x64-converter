"""Minimal self-relative security descriptor builder/parser (for new keys and tests)."""
from __future__ import annotations

import struct
from dataclasses import dataclass

SE_DACL_PRESENT = 0x0004
SE_SELF_RELATIVE = 0x8000
SE_DACL_PROTECTED = 0x1000
SE_DACL_AUTO_INHERITED = 0x0400

ACCESS_ALLOWED_ACE_TYPE = 0
CONTAINER_INHERIT_ACE = 0x02
OBJECT_INHERIT_ACE = 0x01
INHERIT_ONLY_ACE = 0x08
INHERITED_ACE = 0x10

KEY_READ = 0x20019
KEY_ALL_ACCESS = 0xF003F
GENERIC_ALL = 0x10000000
GENERIC_READ = 0x80000000


def sid_to_bytes(sid: str) -> bytes:
    parts = sid.split("-")
    if parts[0].upper() != "S":
        raise ValueError(sid)
    rev = int(parts[1])
    auth = int(parts[2])
    subs = [int(x) for x in parts[3:]]
    return struct.pack("<BB", rev, len(subs)) + auth.to_bytes(6, "big") + b"".join(struct.pack("<I", s) for s in subs)


def sid_from_bytes(b: bytes, off: int = 0) -> tuple[str, int]:
    rev, n = b[off], b[off + 1]
    auth = int.from_bytes(b[off + 2:off + 8], "big")
    subs = struct.unpack_from(f"<{n}I", b, off + 8)
    return "S-%d-%d" % (rev, auth) + "".join(f"-{s}" for s in subs), 8 + 4 * n


@dataclass(frozen=True)
class Ace:
    sid: str
    mask: int
    flags: int = 0
    type: int = ACCESS_ALLOWED_ACE_TYPE


def build_sd(owner: str, group: str, aces: list[Ace], control: int = SE_DACL_PRESENT) -> bytes:
    ace_bytes = b""
    for a in aces:
        sb = sid_to_bytes(a.sid)
        ace_bytes += struct.pack("<BBHI", a.type, a.flags, 8 + len(sb), a.mask) + sb
    acl = struct.pack("<BBHHH", 2, 0, 8 + len(ace_bytes), len(aces), 0) + ace_bytes
    ob, gb = sid_to_bytes(owner), sid_to_bytes(group)
    hdr = 20
    o_off, g_off = hdr, hdr + len(ob)
    d_off = g_off + len(gb)
    return struct.pack("<BBHIIII", 1, 0, control | SE_SELF_RELATIVE, o_off, g_off, 0, d_off) + ob + gb + acl


def parse_sd(b: bytes) -> dict:
    rev, _, control, o, g, s, d = struct.unpack_from("<BBHIIII", b, 0)
    out: dict = {"control": control, "owner": None, "group": None, "dacl": None}
    if o:
        out["owner"] = sid_from_bytes(b, o)[0]
    if g:
        out["group"] = sid_from_bytes(b, g)[0]
    if d and control & SE_DACL_PRESENT:
        _, _, size, count, _ = struct.unpack_from("<BBHHH", b, d)
        aces = []
        p = d + 8
        for _ in range(count):
            t, fl, sz = struct.unpack_from("<BBH", b, p)
            if t in (0, 1):
                mask, = struct.unpack_from("<I", b, p + 4)
                aces.append(Ace(sid_from_bytes(b, p + 8)[0], mask, fl, t))
            p += sz
        out["dacl"] = aces
    return out


# A typical HKLM\SOFTWARE-style descriptor: Administrators/SYSTEM full, Users read.
DEFAULT_KEY_SD = build_sd(
    "S-1-5-32-544", "S-1-5-18",
    [Ace("S-1-5-32-544", KEY_ALL_ACCESS, CONTAINER_INHERIT_ACE),
     Ace("S-1-5-18", KEY_ALL_ACCESS, CONTAINER_INHERIT_ACE),
     Ace("S-1-5-32-545", KEY_READ, CONTAINER_INHERIT_ACE)],
    control=SE_DACL_PRESENT | SE_DACL_AUTO_INHERITED,
)
