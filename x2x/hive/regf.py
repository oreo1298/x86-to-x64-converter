"""Pure-Python Windows registry hive (regf) reader and writer.

Why our own: see DECISIONS.md D-002 (class names for the LSA boot key, log
replay, one implementation for WinPE and Linux).

Format reference: Maxim Suhanov, "Windows registry file format specification"
(github.com/msuhanov/regf). Offsets below are relative to the start of the
cell *data* (after the 4-byte cell size), and cell offsets are relative to
the start of the hive-bins data (file offset 0x1000), as on disk.

Reader: lazy; keys and values are decoded on demand from the file buffer, so
a 150 MB SOFTWARE hive doesn't become millions of Python objects.

Writer (`write_hive`): serializes a whole tree (anything that quacks like
`Node`, see x2x/hive/tree.py) into a fresh, compact hive, the way
RegSaveKey does. Output is deterministic for a given input and timestamp.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Callable, Iterable, Iterator, Optional, Protocol, Sequence

BASE_BLOCK_SIZE = 4096
HBIN_HEADER_SIZE = 32
BIG_DATA_THRESHOLD = 16344   # CM_KEY_VALUE_BIG: data larger than this uses 'db' (hive minor >= 4)
BIG_DATA_SEGMENT = 16344
MAX_LEAF_ENTRIES = 511       # lh/lf entries per leaf before we split under an 'ri' (fits one 4 KiB page)
NONE_OFFSET = 0xFFFFFFFF

# nk flags
KEY_VOLATILE = 0x0001
KEY_HIVE_EXIT = 0x0002
KEY_HIVE_ENTRY = 0x0004
KEY_NO_DELETE = 0x0008
KEY_SYM_LINK = 0x0010
KEY_COMP_NAME = 0x0020
KEY_PREDEF_HANDLE = 0x0040
# vk flags
VALUE_COMP_NAME = 0x0001

# value types
REG_NONE = 0
REG_SZ = 1
REG_EXPAND_SZ = 2
REG_BINARY = 3
REG_DWORD = 4
REG_DWORD_BIG_ENDIAN = 5
REG_LINK = 6
REG_MULTI_SZ = 7
REG_RESOURCE_LIST = 8
REG_FULL_RESOURCE_DESCRIPTOR = 9
REG_RESOURCE_REQUIREMENTS_LIST = 10
REG_QWORD = 11

TYPE_NAMES = {
    0: "REG_NONE", 1: "REG_SZ", 2: "REG_EXPAND_SZ", 3: "REG_BINARY", 4: "REG_DWORD",
    5: "REG_DWORD_BIG_ENDIAN", 6: "REG_LINK", 7: "REG_MULTI_SZ", 8: "REG_RESOURCE_LIST",
    9: "REG_FULL_RESOURCE_DESCRIPTOR", 10: "REG_RESOURCE_REQUIREMENTS_LIST", 11: "REG_QWORD",
}


class HiveError(Exception):
    """Malformed or unsupported hive."""


class DirtyHiveError(HiveError):
    """Primary file is dirty (sequence numbers differ) and logs weren't replayed."""


# ---------------------------------------------------------------------------
# Name collation (must match the kernel's for subkey-list order and lh hashes)
# ---------------------------------------------------------------------------

def upcase_char(c: str) -> str:
    """Approximation of RtlUpcaseUnicodeChar for one UTF-16 code unit.

    ASCII is exact. Above 0x7F we use Python's single-character uppercase
    mapping when it maps to exactly one BMP character (so 'ß' stays 'ß', as in
    Windows). Known residual risk: rare characters where the NLS upcase table
    and Unicode disagree; see DESIGN.md "Hive writer".
    """
    o = ord(c)
    if o < 0x80:
        return chr(o - 32) if 0x61 <= o <= 0x7A else c
    u = c.upper()
    if len(u) == 1 and ord(u) <= 0xFFFF:
        return u
    return c


def _utf16_units(s: str) -> list[str]:
    if all(ord(ch) <= 0xFFFF for ch in s):
        return list(s)
    b = s.encode("utf-16-le", "surrogatepass")
    return [b[i:i + 2].decode("utf-16-le", "surrogatepass") for i in range(0, len(b), 2)]


def collation_key(name: str) -> tuple[int, ...]:
    """Sort key for subkey lists: upcased UTF-16 code units, ordinal."""
    return tuple(ord(upcase_char(u)) for u in _utf16_units(name))


def lh_hash(name: str) -> int:
    h = 0
    for u in _utf16_units(name):
        h = (h * 37 + ord(upcase_char(u))) & 0xFFFFFFFF
    return h


def name_key(name: str) -> str:
    """Case-insensitive dictionary key for names."""
    return "".join(upcase_char(u) for u in _utf16_units(name))


def _compressible(name: str) -> bool:
    return all(ord(ch) < 0x100 for ch in name)


def _encode_name(name: str) -> tuple[bytes, bool]:
    if _compressible(name):
        return name.encode("latin-1"), True
    return name.encode("utf-16-le", "surrogatepass"), False


def _decode_name(raw: bytes, compressed: bool) -> str:
    if compressed:
        return raw.decode("latin-1")
    return raw.decode("utf-16-le", "surrogatepass")


def _utf16_len(name: str) -> int:
    return len(name.encode("utf-16-le", "surrogatepass"))


# ---------------------------------------------------------------------------
# Base block
# ---------------------------------------------------------------------------

def base_block_checksum(b: bytes) -> int:
    x = 0
    for (v,) in struct.iter_unpack("<I", b[:508]):
        x ^= v
    if x == 0xFFFFFFFF:
        return 0xFFFFFFFE
    if x == 0:
        return 1
    return x


@dataclass
class BaseBlock:
    seq1: int
    seq2: int
    timestamp: int
    major: int
    minor: int
    file_type: int
    file_format: int
    root_offset: int
    hbins_size: int
    clustering: int
    file_name: bytes          # 64 bytes, UTF-16LE tail of the path
    raw: bytes                # full 4096 bytes as read (or template)

    @classmethod
    def parse(cls, b: bytes) -> "BaseBlock":
        if len(b) < BASE_BLOCK_SIZE or b[:4] != b"regf":
            raise HiveError("not a registry hive (no 'regf' signature)")
        (seq1, seq2, ts, major, minor, ftype, ffmt, root, size, clus) = struct.unpack_from("<IIQIIIIIII", b, 4)
        return cls(seq1, seq2, ts, major, minor, ftype, ffmt, root, size, clus, bytes(b[0x30:0x70]), bytes(b[:BASE_BLOCK_SIZE]))

    @property
    def checksum_ok(self) -> bool:
        stored = struct.unpack_from("<I", self.raw, 0x1FC)[0]
        return stored == base_block_checksum(self.raw)

    @property
    def is_dirty(self) -> bool:
        return self.seq1 != self.seq2

    def serialize(self) -> bytes:
        b = bytearray(self.raw if len(self.raw) == BASE_BLOCK_SIZE else bytes(BASE_BLOCK_SIZE))
        b[0:4] = b"regf"
        struct.pack_into("<IIQIIIIIII", b, 4, self.seq1, self.seq2, self.timestamp, self.major, self.minor,
                         self.file_type, self.file_format, self.root_offset, self.hbins_size, self.clustering)
        fn = (self.file_name + bytes(64))[:64]
        b[0x30:0x70] = fn
        struct.pack_into("<I", b, 0xFF8, 0)  # boot type
        struct.pack_into("<I", b, 0xFFC, 0)  # boot recover
        struct.pack_into("<I", b, 0x1FC, base_block_checksum(bytes(b)))
        return bytes(b)


# ---------------------------------------------------------------------------
# Reader
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Value:
    name: str
    type: int
    data: bytes

    def __repr__(self) -> str:  # pragma: no cover - debug aid
        return f"Value({self.name!r}, {TYPE_NAMES.get(self.type, self.type)}, {len(self.data)} bytes)"


class Hive:
    """A hive file in memory (bytes/bytearray/mmap)."""

    def __init__(self, data, *, path: Optional[str] = None, allow_dirty: bool = False):
        self.buf = memoryview(data)
        self.path = path
        self.base = BaseBlock.parse(bytes(self.buf[:BASE_BLOCK_SIZE]))
        if self.base.major != 1 or self.base.minor not in (2, 3, 4, 5, 6):
            raise HiveError(f"unsupported hive version {self.base.major}.{self.base.minor}")
        if self.base.is_dirty and not allow_dirty:
            raise DirtyHiveError(f"{path or 'hive'} is dirty (seq {self.base.seq1} != {self.base.seq2}); replay logs first")
        self.data_end = BASE_BLOCK_SIZE + self.base.hbins_size
        if self.data_end > len(self.buf):
            raise HiveError(f"hive truncated: header says {self.base.hbins_size} bytes of bins, file has {len(self.buf) - BASE_BLOCK_SIZE}")
        self._sd_cache: dict[int, bytes] = {}

    @classmethod
    def open(cls, path: str, *, replay_logs: bool = True, allow_dirty: bool = False) -> "Hive":
        with open(path, "rb") as f:
            data = f.read()
        base = BaseBlock.parse(data)
        if base.is_dirty and replay_logs:
            from x2x.hive import logs
            data, _info = logs.recover(path, data)
        return cls(data, path=path, allow_dirty=allow_dirty)

    # -- cells --
    def cell(self, off: int) -> memoryview:
        """Data of the allocated cell at hive-bins offset `off` (without the size field)."""
        if off == NONE_OFFSET or off < 0:
            raise HiveError("null cell offset")
        pos = BASE_BLOCK_SIZE + off
        if pos + 4 > self.data_end:
            raise HiveError(f"cell offset 0x{off:x} out of range")
        size = abs(struct.unpack_from("<i", self.buf, pos)[0])
        if size < 4 or pos + size > self.data_end:
            raise HiveError(f"bad cell size {size} at 0x{off:x}")
        return self.buf[pos + 4:pos + size]

    @property
    def root(self) -> "Key":
        return Key(self, self.base.root_offset, "")

    def key(self, path: str) -> Optional["Key"]:
        k = self.root
        for part in [p for p in path.replace("/", "\\").split("\\") if p]:
            k = k.subkey(part)
            if k is None:
                return None
        return k

    def security(self, off: int) -> bytes:
        if off == NONE_OFFSET:
            return b""
        sd = self._sd_cache.get(off)
        if sd is None:
            c = self.cell(off)
            if bytes(c[:2]) != b"sk":
                raise HiveError(f"expected sk at 0x{off:x}")
            size = struct.unpack_from("<I", c, 0x10)[0]
            sd = bytes(c[0x14:0x14 + size])
            self._sd_cache[off] = sd
        return sd

    def walk(self) -> Iterator[tuple[str, "Key"]]:
        """Depth-first (path, key) for every key, root first (path '')."""
        stack = [self.root]
        while stack:
            k = stack.pop()
            yield k.path, k
            stack.extend(reversed(k.subkeys()))


class Key:
    __slots__ = ("hive", "offset", "_c", "path", "_name")

    def __init__(self, hive: Hive, offset: int, path: Optional[str]):
        self.hive = hive
        self.offset = offset
        c = hive.cell(offset)
        if bytes(c[:2]) != b"nk":
            raise HiveError(f"expected nk at 0x{offset:x}, got {bytes(c[:2])!r}")
        self._c = c
        self._name: Optional[str] = None
        self.path = path if path is not None else ""

    def _u32(self, o: int) -> int:
        return struct.unpack_from("<I", self._c, o)[0]

    @property
    def flags(self) -> int:
        return struct.unpack_from("<H", self._c, 2)[0]

    @property
    def timestamp(self) -> int:
        return struct.unpack_from("<Q", self._c, 4)[0]

    @property
    def access_bits(self) -> int:
        return self._u32(0x0C)

    @property
    def parent_offset(self) -> int:
        return self._u32(0x10)

    @property
    def subkey_count(self) -> int:
        return self._u32(0x14)

    @property
    def value_count(self) -> int:
        return self._u32(0x24)

    @property
    def user_flags(self) -> int:
        """Upper 16 bits of the 'largest subkey name length' field (virtualization/user/debug flags)."""
        return self._u32(0x34) >> 16

    @property
    def name(self) -> str:
        if self._name is None:
            n = struct.unpack_from("<H", self._c, 0x48)[0]
            self._name = _decode_name(bytes(self._c[0x4C:0x4C + n]), bool(self.flags & KEY_COMP_NAME))
        return self._name

    @property
    def class_raw(self) -> Optional[bytes]:
        off = self._u32(0x30)
        n = struct.unpack_from("<H", self._c, 0x4A)[0]
        if off == NONE_OFFSET or n == 0:
            return None
        return bytes(self.hive.cell(off)[:n])

    @property
    def class_name(self) -> Optional[str]:
        raw = self.class_raw
        return None if raw is None else raw.decode("utf-16-le", "surrogatepass")

    @property
    def sd(self) -> bytes:
        return self.hive.security(self._u32(0x2C))

    @property
    def sd_offset(self) -> int:
        return self._u32(0x2C)

    def _child_path(self, name: str) -> str:
        return name if not self.path else self.path + "\\" + name

    def subkey_offsets(self) -> list[int]:
        if self.subkey_count == 0:
            return []
        out: list[int] = []
        self._read_list(self._u32(0x1C), out, 0)
        return out

    def _read_list(self, off: int, out: list[int], depth: int) -> None:
        if depth > 8:
            raise HiveError("subkey index nested too deeply")
        c = self.hive.cell(off)
        sig = bytes(c[:2])
        n = struct.unpack_from("<H", c, 2)[0]
        if sig in (b"lf", b"lh"):
            out.extend(struct.unpack_from("<I", c, 4 + 8 * i)[0] for i in range(n))
        elif sig == b"li":
            out.extend(struct.unpack_from(f"<{n}I", c, 4))
        elif sig == b"ri":
            for sub in struct.unpack_from(f"<{n}I", c, 4):
                self._read_list(sub, out, depth + 1)
        else:
            raise HiveError(f"unknown subkey list signature {sig!r} at 0x{off:x}")

    def subkeys(self) -> list["Key"]:
        return [Key(self.hive, o, None)._with_parent_path(self) for o in self.subkey_offsets()]

    def _with_parent_path(self, parent: "Key") -> "Key":
        self.path = parent._child_path(self.name)
        return self

    def subkey(self, name: str) -> Optional["Key"]:
        want = name_key(name)
        for o in self.subkey_offsets():
            k = Key(self.hive, o, None)
            if name_key(k.name) == want:
                return k._with_parent_path(self)
        return None

    def value_offsets(self) -> list[int]:
        n = self.value_count
        if n == 0:
            return []
        c = self.hive.cell(self._u32(0x28))
        return list(struct.unpack_from(f"<{n}I", c, 0))

    def values(self) -> list[Value]:
        return [self._read_value(o) for o in self.value_offsets()]

    def value(self, name: str) -> Optional[Value]:
        want = name_key(name)
        for o in self.value_offsets():
            vname = self._value_name(o)
            if name_key(vname) == want:
                return self._read_value(o)
        return None

    def _value_name(self, off: int) -> str:
        c = self.hive.cell(off)
        if bytes(c[:2]) != b"vk":
            raise HiveError(f"expected vk at 0x{off:x}")
        n, = struct.unpack_from("<H", c, 2)
        fl, = struct.unpack_from("<H", c, 0x10)
        return _decode_name(bytes(c[0x14:0x14 + n]), bool(fl & VALUE_COMP_NAME))

    def _read_value(self, off: int) -> Value:
        c = self.hive.cell(off)
        if bytes(c[:2]) != b"vk":
            raise HiveError(f"expected vk at 0x{off:x}")
        n, size, doff, vtype, fl = struct.unpack_from("<HIIIH", c, 2)
        name = _decode_name(bytes(c[0x14:0x14 + n]), bool(fl & VALUE_COMP_NAME))
        if size & 0x80000000:
            ln = size & 0x7FFFFFFF
            data = struct.pack("<I", doff)[:min(ln, 4)]
        elif size == 0:
            data = b""
        else:
            data = self._read_data(doff, size)
        return Value(name, vtype, data)

    def _read_data(self, doff: int, size: int) -> bytes:
        d = self.hive.cell(doff)
        nseg_expected = -(-size // BIG_DATA_SEGMENT)
        if (size > BIG_DATA_THRESHOLD and self.hive.base.minor >= 4 and bytes(d[:2]) == b"db"
                and len(d) >= 8 and struct.unpack_from("<H", d, 2)[0] == nseg_expected):
            nseg, segs_off = struct.unpack_from("<HI", d, 2)
            segs = struct.unpack_from(f"<{nseg}I", self.hive.cell(segs_off), 0)
            parts = []
            remaining = size
            for s in segs:
                chunk = self.hive.cell(s)
                take = min(remaining, BIG_DATA_SEGMENT, len(chunk))
                parts.append(bytes(chunk[:take]))
                remaining -= take
            return b"".join(parts)
        return bytes(d[:size])

    # Node protocol (so a reader Key can be fed straight to write_hive)
    def iter_values(self) -> list[Value]:
        return self.values()

    def iter_children(self) -> list["Key"]:
        return self.subkeys()

    def __repr__(self) -> str:  # pragma: no cover
        return f"Key({self.path or '<root>'!r} @0x{self.offset:x})"


# ---------------------------------------------------------------------------
# Writer
# ---------------------------------------------------------------------------

class Node(Protocol):
    """What the writer needs from a key. See x2x/hive/tree.py for implementations."""
    name: str
    class_raw: Optional[bytes]
    sd: bytes
    timestamp: int
    flags: int
    user_flags: int

    def iter_values(self) -> Iterable[Value]: ...
    def iter_children(self) -> Iterable["Node"]: ...


_NK_FMT = "<2sHQ" + "I" * 15 + "HH"
assert struct.calcsize(_NK_FMT) == 0x4C


class _Out:
    """Cell allocator over a growing bytearray of hive bins."""

    def __init__(self, timestamp: int):
        self.b = bytearray()
        self.bin_start = 0
        self.bin_end = 0
        self.pos = 0
        self.timestamp = timestamp

    def _new_bin(self, need: int) -> None:
        self._close_bin()
        size = max(4096, -(-(need + HBIN_HEADER_SIZE) // 4096) * 4096)
        start = len(self.b)
        self.b.extend(bytes(size))
        struct.pack_into("<4sIIQQI", self.b, start, b"hbin", start, size, 0, self.timestamp if start == 0 else 0, 0)
        self.bin_start, self.bin_end, self.pos = start, start + size, start + HBIN_HEADER_SIZE

    def _close_bin(self) -> None:
        if self.bin_end > self.pos:
            struct.pack_into("<i", self.b, self.pos, self.bin_end - self.pos)  # free cell
            self.pos = self.bin_end

    def alloc(self, data_len: int) -> int:
        size = (data_len + 4 + 7) & ~7
        if self.pos + size > self.bin_end:
            self._new_bin(size)
        off = self.pos
        struct.pack_into("<i", self.b, off, -size)
        self.pos += size
        return off

    def put(self, data: bytes) -> int:
        off = self.alloc(len(data))
        self.b[off + 4:off + 4 + len(data)] = data
        return off

    def finish(self) -> bytes:
        self._close_bin()
        return bytes(self.b)


@dataclass
class WriteStats:
    keys: int = 0
    values: int = 0
    security_descriptors: int = 0
    big_values: int = 0
    bytes: int = 0


def write_hive(root: Node, *, minor: int = 5, timestamp: int, template: Optional[BaseBlock] = None,
               file_name: Optional[str] = None, sequence: Optional[int] = None,
               root_parent: Optional[int] = None, stats: Optional[WriteStats] = None) -> bytes:
    """Serialize `root` and everything under it into a complete hive file."""
    st = stats if stats is not None else WriteStats()
    out = _Out(timestamp)
    out._new_bin(0)
    sk_cells: dict[bytes, int] = {}
    sk_refs: dict[int, int] = {}

    def put_sd(sd: bytes) -> int:
        off = sk_cells.get(sd)
        if off is None:
            off = out.put(b"sk" + bytes(2) + struct.pack("<IIII", 0, 0, 0, len(sd)) + sd)
            sk_cells[sd] = off
            sk_refs[off] = 0
        sk_refs[off] += 1
        return off

    def put_value(v: Value) -> int:
        nraw, comp = _encode_name(v.name)
        data = v.data
        ln = len(data)
        if ln <= 4:
            size_field = 0x80000000 | ln
            doff = struct.unpack("<I", (data + bytes(4))[:4])[0]
        else:
            size_field = ln
            if ln > BIG_DATA_THRESHOLD and minor >= 4:
                # Every segment cell gets the full CM_KEY_VALUE_BIG capacity, the last one zero-padded:
                # Windows CI showed the kernel silently drops ("self-heals") a big value whose last
                # segment cell is shorter (16345-byte value -> second cell of 8 bytes).
                segs = [out.put(data[i:i + BIG_DATA_SEGMENT].ljust(BIG_DATA_SEGMENT, b"\0"))
                        for i in range(0, ln, BIG_DATA_SEGMENT)]
                seglist = out.put(struct.pack(f"<{len(segs)}I", *segs))
                doff = out.put(b"db" + struct.pack("<HI", len(segs), seglist))
                st.big_values += 1
            else:
                doff = out.put(data)
        vk = b"vk" + struct.pack("<HIIIHH", len(nraw), size_field, doff, v.type, VALUE_COMP_NAME if comp else 0, 0) + nraw
        st.values += 1
        return out.put(vk)

    def put_key(node: Node, parent_off: int, is_root: bool) -> tuple[int, str]:
        name = node.name
        nraw, comp = _encode_name(name)
        flags = node.flags & ~(KEY_COMP_NAME | KEY_VOLATILE | KEY_HIVE_ENTRY | KEY_NO_DELETE | KEY_HIVE_EXIT)
        if comp:
            flags |= KEY_COMP_NAME
        if is_root:
            flags |= KEY_HIVE_ENTRY | KEY_NO_DELETE
        nk_len = 0x4C + len(nraw)
        nk_off = out.alloc(nk_len)
        st.keys += 1
        cls = node.class_raw or b""
        cls_off = out.put(cls) if cls else NONE_OFFSET
        sd_off = put_sd(node.sd) if node.sd else NONE_OFFSET

        values = list(node.iter_values())
        max_vname = max((_utf16_len(v.name) for v in values), default=0)
        max_vdata = max((len(v.data) for v in values), default=0)
        vlist_off = NONE_OFFSET
        if values:
            voffs = [put_value(v) for v in values]
            vlist_off = out.put(struct.pack(f"<{len(voffs)}I", *voffs))

        children = list(node.iter_children())
        seen: dict[str, str] = {}
        for ch in children:
            k = name_key(ch.name)
            if k in seen:
                raise HiveError(f"duplicate subkey name {ch.name!r} under {name!r}")
            seen[k] = ch.name
        children.sort(key=lambda ch: collation_key(ch.name))
        entries: list[tuple[int, str]] = []
        max_cname = 0
        max_cls = 0
        for ch in children:
            entries.append(put_key(ch, nk_off, False))
            max_cname = max(max_cname, _utf16_len(ch.name))
            max_cls = max(max_cls, len(ch.class_raw or b""))
        sublist_off = put_subkey_list(entries) if entries else NONE_OFFSET

        nk = bytearray(nk_len)
        struct.pack_into(_NK_FMT, nk, 0, b"nk", flags, node.timestamp, 0,
                         (root_parent if (is_root and root_parent is not None) else parent_off),
                         len(entries), 0, sublist_off, NONE_OFFSET, len(values), vlist_off, sd_off, cls_off,
                         (max_cname & 0xFFFF) | ((node.user_flags & 0xFFFF) << 16), max_cls, max_vname, max_vdata, 0,
                         len(nraw), len(cls))
        nk[0x4C:] = nraw
        out.b[nk_off + 4:nk_off + 4 + nk_len] = nk
        return nk_off, name

    def put_leaf(entries: Sequence[tuple[int, str]]) -> int:
        if minor >= 5:
            body = b"".join(struct.pack("<II", off, lh_hash(nm)) for off, nm in entries)
            return out.put(b"lh" + struct.pack("<H", len(entries)) + body)
        body = b"".join(struct.pack("<I", off) + (nm.encode("latin-1", "replace") + bytes(4))[:4] for off, nm in entries)
        return out.put(b"lf" + struct.pack("<H", len(entries)) + body)

    def put_subkey_list(entries: list[tuple[int, str]]) -> int:
        if len(entries) <= MAX_LEAF_ENTRIES:
            return put_leaf(entries)
        leaves = [put_leaf(entries[i:i + MAX_LEAF_ENTRIES]) for i in range(0, len(entries), MAX_LEAF_ENTRIES)]
        return out.put(b"ri" + struct.pack(f"<H{len(leaves)}I", len(leaves), *leaves))

    root_off, _ = put_key(root, 0, True)

    # Link the security descriptors into the circular list and set refcounts.
    offs = list(sk_cells.values())
    for i, off in enumerate(offs):
        flink = offs[(i + 1) % len(offs)]
        blink = offs[(i - 1) % len(offs)]
        struct.pack_into("<III", out.b, off + 4 + 4, flink, blink, sk_refs[off])
    st.security_descriptors = len(offs)

    bins = out.finish()
    seq = sequence if sequence is not None else (template.seq2 + 1 if template else 1)
    if template is not None:
        base = BaseBlock(**{**template.__dict__})
    else:
        base = BaseBlock(0, 0, 0, 1, minor, 0, 1, 0, 0, 1, bytes(64), bytes(BASE_BLOCK_SIZE))
    base.seq1 = base.seq2 = seq
    base.timestamp = timestamp
    base.major, base.minor = 1, minor
    base.file_type, base.file_format, base.clustering = 0, 1, 1
    base.root_offset = root_off
    base.hbins_size = len(bins)
    if file_name is not None:
        base.file_name = file_name.encode("utf-16-le")[-64:]
    data = base.serialize() + bins
    st.bytes = len(data)
    return data


# ---------------------------------------------------------------------------
# Convenience
# ---------------------------------------------------------------------------

def check_structure(hive: Hive, on_error: Optional[Callable[[str], None]] = None) -> int:
    """Walk every key and value; return the number of keys. Raises HiveError on the first problem
    unless `on_error` is given."""
    n = 0
    for path, k in hive.walk():
        try:
            k.name; k.class_raw; k.sd
            for _ in k.values():
                pass
            if k.subkey_count != len(k.subkey_offsets()):
                raise HiveError(f"{path}: subkey count mismatch")
        except HiveError as e:
            if on_error is None:
                raise
            on_error(f"{path}: {e}")
        n += 1
    return n
