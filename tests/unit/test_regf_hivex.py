"""Cross-check our writer/reader against libhivex, an independent implementation."""
import struct

import pytest

from x2x.hive.regf import Hive, REG_DWORD, REG_SZ
from tests.unit.test_regf import build, sample_spec, sz

pytestmark = pytest.mark.hivex


def hivex_dump(path):
    import hivex
    h = hivex.Hivex(path)
    out = {}

    def walk(node, p):
        vals = {}
        for v in h.node_values(node):
            t, data = h.value_value(v)
            vals[h.value_key(v)] = (t, data)
        out[p] = vals
        for c in h.node_children(node):
            walk(c, (p + "\\" if p else "") + h.node_name(c))
    walk(h.root(), "")
    return out


def ours_dump(data):
    hv = Hive(data)
    return {p: {v.name: (v.type, v.data) for v in k.values()} for p, k in hv.walk()}


# Earlier our writer made the last big-data segment cell only as long as its data;
# libhivex then returned 16344 of 16345 bytes and Windows silently dropped the
# value. Segment cells are now always CM_KEY_VALUE_BIG long and all three agree.
HIVEX_DISAGREES: set = set()


def _drop(d):
    return {p: {k: v for k, v in vals.items() if (p, k) not in HIVEX_DISAGREES} for p, vals in d.items()}


def test_hivex_reads_our_hive(tmp_path):
    p = tmp_path / "t.hiv"
    p.write_bytes(build())
    hx, ours = hivex_dump(str(p)), ours_dump(p.read_bytes())
    assert _drop(hx) == _drop(ours)
    assert len(ours["Values"]["edge1"][1]) == 16345
    assert len(hx["Values"]["edge1"][1]) in (16344, 16345)


def test_we_read_hivex_modified_hive(tmp_path):
    import hivex
    p = tmp_path / "t.hiv"
    p.write_bytes(build())
    h = hivex.Hivex(str(p), write=True)
    root = h.root()
    n = h.node_add_child(root, "AddedByHivex")
    h.node_set_value(n, {"key": "s", "t": REG_SZ, "value": sz("hello")})
    h.node_set_value(n, {"key": "big", "t": 3, "value": b"\x11" * 50000})
    vals = h.node_get_child(root, "Values")
    h.node_set_value(vals, {"key": "four", "t": REG_DWORD, "value": struct.pack("<I", 44)})
    many = h.node_get_child(root, "Many")
    h.node_delete_child(h.node_get_child(many, "Sub00007"))
    h.commit(None)
    data = p.read_bytes()
    ours = ours_dump(data)
    assert _drop(ours) == _drop(hivex_dump(str(p)))
    assert ours["AddedByHivex"]["s"] == (REG_SZ, sz("hello"))
    assert ours["AddedByHivex"]["big"][1] == b"\x11" * 50000
    assert ours["Values"]["four"] == (REG_DWORD, struct.pack("<I", 44))
    assert "Many\\Sub00007" not in ours and "Many\\Sub00008" in ours
    # and our class names survive hivex's rewrite
    assert Hive(data).key("Lsa\\JD").class_name == "c2e4a6f0"
