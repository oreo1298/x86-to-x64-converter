"""LSA boot key transplant (DESIGN §6.6)."""
import pytest

from x2x.hive.regf import REG_DWORD, Hive, write_hive
from x2x.hive.tree import Overlay, from_dict
from x2x.plan.bootkey import (PERMUTATION, BootKeyError, boot_key_fingerprint, control_sets, read_boot_key,
                              transplant, unscramble)

TS = 0x01DB0000_00000000


def dw(n):
    return REG_DWORD, n.to_bytes(4, "little")


def system(classes_by_cs: dict, select=(1, 1, 1)) -> dict:
    cur, default, lkg = select
    keys = {"Select": {"values": {"Current": dw(cur), "Default": dw(default), "LastKnownGood": dw(lkg), "Failed": dw(0)}}}
    for cs, classes in classes_by_cs.items():
        lsa = {n: {"class": c.encode("utf-16-le")} for n, c in zip(("JD", "Skew1", "GBG", "Data"), classes)}
        keys[cs] = {"keys": {"Control": {"keys": {"Lsa": {"values": {"LimitBlankPasswordUse": dw(1)}, "keys": lsa}}}}}
    return {"keys": keys}


SRC = ("a1b2c3d4", "e5f60718", "293a4b5c", "6d7e8f90")
DST = ("00112233", "44556677", "8899aabb", "ccddeeff")


def hive(spec) -> Hive:
    return Hive(write_hive(from_dict("ROOT", spec, timestamp=TS), timestamp=TS))


def test_unscramble_is_the_documented_permutation():
    parts = {n: bytes(range(4 * i, 4 * i + 4)).hex().encode("utf-16-le") for i, n in enumerate(("JD", "Skew1", "GBG", "Data"))}
    assert unscramble(parts) == bytes(PERMUTATION)


def test_transplant_every_control_set_roundtrip():
    src = hive(system({"ControlSet001": SRC, "ControlSet002": SRC}, select=(1, 1, 2)))
    dst = hive(system({"ControlSet001": DST, "ControlSet002": DST}))
    ov = Overlay(dst.root)
    rec = transplant(src.root, ov)
    assert rec["control_sets"] == ["ControlSet001", "ControlSet002"]
    assert rec["source_fingerprint"] == rec["target_fingerprint_after"] != rec["target_fingerprint_before"]
    out = Hive(write_hive(ov, timestamp=TS))
    for cs in ("ControlSet001", "ControlSet002"):
        for n, c in zip(("JD", "Skew1", "GBG", "Data"), SRC):
            assert out.key(f"{cs}\\Control\\Lsa\\{n}").class_raw == c.encode("utf-16-le")
        # values in the Lsa key are untouched
        assert out.key(f"{cs}\\Control\\Lsa").value("LimitBlankPasswordUse").data == (1).to_bytes(4, "little")
    assert boot_key_fingerprint(out) == boot_key_fingerprint(src) == rec["source_fingerprint"]
    assert "a1b2" not in repr(rec)                    # never the key or its scrambled parts


def test_memkey_target_and_select_names_missing_set():
    src = hive(system({"ControlSet001": SRC}))
    dst = from_dict("ROOT", system({"ControlSet001": DST}, select=(1, 1, 3)), timestamp=TS)
    assert control_sets(dst) == ["ControlSet001", "ControlSet003"]
    rec = transplant(src.root, dst)
    assert rec["control_sets"] == ["ControlSet001"]       # 003 doesn't exist in the image: skipped
    assert read_boot_key(dst)[0] == read_boot_key(src.root)[0]


def test_inconsistent_source_refused():
    src = hive(system({"ControlSet001": SRC, "ControlSet002": DST}, select=(1, 1, 2)))
    with pytest.raises(BootKeyError, match="different boot key"):
        transplant(src.root, Overlay(hive(system({"ControlSet001": DST})).root))


def test_broken_target_refused():
    src = hive(system({"ControlSet001": SRC}))
    spec = system({"ControlSet001": DST})
    del spec["keys"]["ControlSet001"]["keys"]["Control"]["keys"]["Lsa"]["keys"]["GBG"]
    with pytest.raises(BootKeyError, match="GBG"):
        transplant(src.root, Overlay(hive(spec).root))
    with pytest.raises(BootKeyError, match="Select"):
        read_boot_key(hive({"keys": {}}).root)
