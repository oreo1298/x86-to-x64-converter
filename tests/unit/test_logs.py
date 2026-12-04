import struct

import pytest

from x2x.hive import logs, regf
from x2x.hive.regf import Hive, REG_SZ, write_hive
from x2x.hive.tree import Overlay
from tests.unit.test_regf import TS, build, sz

# SymCrypt unittest/kat_mac.dat [Marvin32]
KAT = [
    ("0000000000000000", b"", "a8eaa47606b024e4"),
    ("b79308cdced93cd5", b"", "aaa117123d71fa79"),
    ("fedcba9876543210", b"Mar", "29fbae8c35d1d409"),
    ("b79308cdced93cd5", b"Marvin", "7c0ae124d1185a37"),
    ("0102030405060708", b"Marvin32", "3909edbb05704048"),
    ("fedcba9876543210", b"Marvin32Check", "ae7b5b9759136f8a"),
    ("b79308cdced93cd5", b"Marvin32Checksu", "70d7b885e76f9345"),
    ("0102030405060708", b"Marvin32Checksum", "655b3156d672b695"),
    ("b79308cdced93cd5", b"abc", "bf6927493943c722"),
]


@pytest.mark.parametrize("key,msg,mac", KAT)
def test_marvin32_kat(key, msg, mac):
    assert logs.marvin32(msg, bytes.fromhex(key)).hex() == mac


def _log_base(primary: bytes, seq: int) -> bytes:
    b = bytearray(primary[:4096])
    struct.pack_into("<II", b, 4, seq, seq)
    struct.pack_into("<I", b, 0x1C, 6)
    struct.pack_into("<I", b, 0x1FC, regf.base_block_checksum(bytes(b)))
    return bytes(b[:512])


def _changed_pages(old: bytes, new: bytes):
    pages = []
    for off in range(4096, max(len(old), len(new)), 4096):
        a, b = old[off:off + 4096], new[off:off + 4096]
        if a != b:
            pages.append((off - 4096, b))
    return pages


def _make_dirty(tmp_path, split=True, corrupt_second=False, gap=False):
    clean = build()
    base = Hive(clean)
    # Same-layout edit: rewrite one value's data in place so pages differ only there
    ov = Overlay(base.root)
    ov.child("Values").set_value("exp", 2, sz("%ProgramFiles(x86)%\\Foo\\foo.exe"))
    ov.ensure("FromLog").set_value("x", REG_SZ, sz("applied"))
    newer = write_hive(ov, timestamp=TS, template=base.base, sequence=base.base.seq2)
    pages = _changed_pages(clean, newer)
    assert pages
    n0 = base.base.seq2 + 1
    half = max(1, len(pages) // 2)
    hb = Hive(newer).base.hbins_size
    e1 = logs.make_log_entry(n0, hb, pages[:half])
    e2 = logs.make_log_entry(n0 + 1, hb, pages[half:] or pages[:1])
    if corrupt_second:
        e2 = e2[:100] + bytes([e2[100] ^ 0xFF]) + e2[101:]
    if gap:
        e2 = logs.make_log_entry(n0 + 2, hb, pages[half:] or pages[:1])
    primary = bytearray(clean)
    struct.pack_into("<I", primary, 4, n0)          # write started, never finished
    struct.pack_into("<I", primary, 0x1FC, regf.base_block_checksum(bytes(primary[:4096])))
    p = tmp_path / "SOFTWARE"
    p.write_bytes(bytes(primary))
    if split:
        (tmp_path / "SOFTWARE.LOG1").write_bytes(_log_base(clean, n0) + e1)
        (tmp_path / "SOFTWARE.LOG2").write_bytes(_log_base(clean, n0 + 1) + e2)
    else:
        (tmp_path / "SOFTWARE.LOG1").write_bytes(_log_base(clean, n0) + e1 + e2)
        (tmp_path / "SOFTWARE.LOG2").write_bytes(b"")
    return p, newer


@pytest.mark.parametrize("split", [True, False])
def test_replay_new_format(tmp_path, split):
    p, newer = _make_dirty(tmp_path, split=split)
    with pytest.raises(regf.DirtyHiveError):
        Hive.open(str(p), replay_logs=False)
    h = Hive.open(str(p))
    assert not h.base.is_dirty
    assert h.key("FromLog").value("x").data == sz("applied")
    assert h.key("Values").value("exp").data == sz("%ProgramFiles(x86)%\\Foo\\foo.exe")
    assert regf.check_structure(h) > 0
    assert h.buf[4096:] == newer[4096:]


def test_replay_stops_at_bad_hash(tmp_path):
    p, _ = _make_dirty(tmp_path, corrupt_second=True)
    data, info = logs.recover(str(p), p.read_bytes())
    assert len(info.applied) == 1
    assert any("hash mismatch" in n for n in info.notes)


def test_replay_stops_at_gap(tmp_path):
    p, _ = _make_dirty(tmp_path, gap=True)
    data, info = logs.recover(str(p), p.read_bytes())
    assert [s for _, s in info.applied] == [info.applied[0][1]]


def test_dirty_without_logs_raises(tmp_path):
    p, _ = _make_dirty(tmp_path)
    (tmp_path / "SOFTWARE.LOG1").unlink()
    (tmp_path / "SOFTWARE.LOG2").unlink()
    with pytest.raises(regf.HiveError):
        Hive.open(str(p))
