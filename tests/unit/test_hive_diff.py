"""x2x/hive/diff.py"""
from x2x.hive.diff import diff_trees
from x2x.hive.regf import REG_DWORD, REG_SZ, Hive, write_hive
from x2x.hive.tree import Overlay, from_dict
from x2x.hive.values import enc_sz

TS = 0x01DB0000_00000000


def h(spec):
    return Hive(write_hive(from_dict("ROOT", spec, timestamp=TS), timestamp=TS))


def test_diff_ops_case_insensitive_and_expanded():
    a = h({"keys": {"Same": {"values": {"V": (REG_SZ, enc_sz("x"))}},
                    "Gone": {"values": {"G": (REG_DWORD, b"\1\0\0\0")}},
                    "Chg": {"values": {"A": (REG_SZ, enc_sz("1")), "Del": (REG_SZ, enc_sz("d"))}}}})
    b = h({"keys": {"SAME": {"values": {"v": (REG_SZ, enc_sz("x"))}},
                    "Chg": {"values": {"A": (REG_SZ, enc_sz("2")), "New": (REG_SZ, enc_sz("n"))}},
                    "Added": {"values": {"X": (REG_SZ, enc_sz("y"))}, "keys": {"Sub": {"values": {"Z": (REG_SZ, enc_sz("z"))}}}}}})
    got = [(c.op, c.path, c.value) for c in diff_trees(a.root, b.root)]
    assert got == [("key_added", "Added", None), ("value_added", "Added", "X"),
                   ("key_added", "Added\\Sub", None), ("value_added", "Added\\Sub", "Z"),
                   ("value_changed", "Chg", "A"), ("value_removed", "Chg", "Del"), ("value_added", "Chg", "New"),
                   ("key_removed", "Gone", None), ("value_removed", "Gone", "G")]
    assert list(diff_trees(a.root, a.root)) == []
    ov = Overlay(a.root)
    ov.child("Same").set_value("V", REG_SZ, enc_sz("changed"))
    [c] = list(diff_trees(a.root, ov))
    assert (c.op, c.as_dict()["before"], c.as_dict()["after"]) == ("value_changed", "REG_SZ:x", "REG_SZ:changed")
    assert [c.path for c in diff_trees(a.root, b.root, skip=lambda p: p.startswith("Added"))
            if c.path.startswith("Added")] == []
