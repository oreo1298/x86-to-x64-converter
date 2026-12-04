import struct

import pytest

from x2x.hive import regf
from x2x.hive.regf import Hive, REG_BINARY, REG_DWORD, REG_EXPAND_SZ, REG_MULTI_SZ, REG_QWORD, REG_SZ, write_hive
from x2x.hive.secdesc import Ace, DEFAULT_KEY_SD, KEY_ALL_ACCESS, build_sd
from x2x.hive.tree import Graft, MemKey, Overlay, from_dict, to_dict

from tests.hivesample import SD2, TS, build, multi, sample_spec, sz  # noqa: F401


def strip(d):
    """to_dict without per-key timestamps (writer copies them, but keep comparisons focused)."""
    return d


def test_roundtrip_exact():
    data = build()
    h = Hive(data)
    assert h.base.checksum_ok
    assert not h.base.is_dirty
    assert to_dict(h.root) == to_dict(from_dict("ROOT", sample_spec(), timestamp=TS))
    assert regf.check_structure(h) > 1300


def test_deterministic():
    assert build() == build()


def test_layout_invariants():
    data = build()
    assert len(data) % 4096 == 0
    h = Hive(data)
    # walk hbins: contiguous, multiples of 4096, cells tile each bin exactly
    pos = 4096
    while pos < len(data):
        sig, off, size = struct.unpack_from("<4sII", data, pos)
        assert sig == b"hbin" and off == pos - 4096 and size % 4096 == 0
        c = pos + 32
        while c < pos + size:
            csize = abs(struct.unpack_from("<i", data, c)[0])
            assert csize >= 8 and csize % 8 == 0
            c += csize
        assert c == pos + size
        pos += size
    # Many: 1300 children -> ri of lh leaves
    many = h.key("Many")
    lst = h.cell(struct.unpack_from("<I", many._c, 0x1C)[0])
    assert bytes(lst[:2]) == b"ri"
    names = [k.name for k in many.subkeys()]
    assert names == sorted(names)
    # case-insensitive collation
    assert [k.name for k in h.key("case").subkeys()] == ["A", "a1", "b", "Z", "_x"]
    # big value used db, threshold value didn't
    vals = {v.name: v for v in h.key("Values").values()}
    assert len(vals["big"].data) == 40960
    assert len(vals["edge"].data) == regf.BIG_DATA_THRESHOLD


def test_lsa_class_names():
    h = Hive(build())
    assert h.key("Lsa\\JD").class_name == "c2e4a6f0"
    assert h.key("lsa\\skew1").class_name == "8be1e2f1"
    assert h.key("Lsa\\Data").sd == SD2
    assert h.key("Lsa").sd == DEFAULT_KEY_SD


def test_security_list_and_refcounts():
    data = build()
    h = Hive(data)
    sk_offs = {k.sd_offset for _, k in h.walk()}
    assert len(sk_offs) == 2
    counts = {}
    for _, k in h.walk():
        counts[k.sd_offset] = counts.get(k.sd_offset, 0) + 1
    for off in sk_offs:
        c = h.cell(off)
        flink, blink, refs = struct.unpack_from("<III", c, 4)
        assert refs == counts[off]
        assert flink in sk_offs and blink in sk_offs


def test_max_lengths():
    h = Hive(build())
    k = h.key("Values")
    c = k._c
    max_vname = struct.unpack_from("<I", c, 0x3C)[0]
    max_vdata = struct.unpack_from("<I", c, 0x40)[0]
    assert max_vname == len("type99") * 2
    assert max_vdata == 40960
    root_max_name = struct.unpack_from("<I", h.root._c, 0x34)[0] & 0xFFFF
    assert root_max_name == max(len(n.encode("utf-16-le")) for n in sample_spec()["keys"])


def test_minor3_uses_lf_and_no_db():
    h = Hive(build(minor=3))
    assert h.base.minor == 3
    assert len(h.key("Values").value("big").data) == 40960
    lst = h.cell(struct.unpack_from("<I", h.key("case")._c, 0x1C)[0])
    assert bytes(lst[:2]) == b"lf"


def test_overlay_and_graft():
    base = Hive(build())
    ov = Overlay(base.root)
    ov.child("Values").set_value("four", REG_DWORD, b"\x05\x00\x00\x00")
    ov.child("Values").delete_value("three")
    ov.delete("Many")
    ov.ensure_path("New\\Path").set_value("x", REG_SZ, sz("y"))

    def rewrite(path, v):
        if v.type in (REG_SZ, REG_EXPAND_SZ) and b"P\x00r\x00o\x00" in v.data:
            return regf.Value(v.name, v.type, v.data.replace("Windows 10 Pro".encode("utf-16-le"), "REWRITTEN".encode("utf-16-le")))
        return v
    ov.put(Graft(base.key("Microsoft"), rewrite, name="Grafted"))
    out = Hive(write_hive(ov, timestamp=TS, template=base.base))
    assert out.key("Many") is None
    assert out.key("Values").value("four").data == b"\x05\x00\x00\x00"
    assert out.key("Values").value("three") is None
    assert out.key("New\\Path").value("x").data == sz("y")
    assert out.key("Grafted\\Windows NT\\CurrentVersion").value("ProductName").data == sz("REWRITTEN")
    assert out.key("Microsoft\\Windows NT\\CurrentVersion").value("ProductName").data == sz("Windows 10 Pro")
    assert out.base.seq1 == out.base.seq2 == base.base.seq2 + 1


def test_dirty_refused():
    data = bytearray(build())
    struct.pack_into("<I", data, 4, 7)  # seq1 != seq2
    struct.pack_into("<I", data, 0x1FC, regf.base_block_checksum(bytes(data)))
    with pytest.raises(regf.DirtyHiveError):
        Hive(bytes(data))
    Hive(bytes(data), allow_dirty=True)


def test_duplicate_child_rejected():
    root = MemKey("R")
    root.add(MemKey("a"))
    with pytest.raises(KeyError):
        root.add(MemKey("A"))
