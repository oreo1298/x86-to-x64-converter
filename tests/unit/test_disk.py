import io
import shutil
import struct
import subprocess

import pytest

from x2x.core import disk


def make_mbr(parts):
    mbr = bytearray(512)
    struct.pack_into("<I", mbr, 440, 0xA1B2C3D4)
    for i, (active, ptype, start, count) in enumerate(parts):
        struct.pack_into("<B3sB3sII", mbr, 446 + 16 * i, 0x80 if active else 0, b"\xfe\xff\xff", ptype, b"\xfe\xff\xff", start, count)
    mbr[510:512] = b"\x55\xAA"
    return bytes(mbr)


@pytest.fixture(scope="module")
def ntfs_disk(tmp_path_factory):
    if not shutil.which("mkntfs"):
        pytest.skip("mkntfs not available")
    d = tmp_path_factory.mktemp("disk")
    vol = d / "vol.img"
    sectors = 40 * 2048
    vol.write_bytes(b"")
    with open(vol, "wb") as f:
        f.truncate(sectors * 512)
    subprocess.run(["mkntfs", "-F", "-Q", "-q", "-s", "512", "-p", "2048", "-H", "255", "-S", "63", "-L", "Windows", str(vol)], check=True)
    img = d / "disk.img"
    with open(img, "wb") as f:
        f.write(make_mbr([(True, 0x07, 2048, sectors)]))
        f.write(bytes(2047 * 512))
        f.write(vol.read_bytes())
    return img


@pytest.mark.ntfs
def test_layout_and_dirty_bit(ntfs_disk):
    with open(ntfs_disk, "rb") as f:
        lay = disk.read_layout(f)
        assert lay.style == "mbr" and lay.signature == 0xA1B2C3D4
        (p,) = lay.partitions
        assert p.active and p.fs == "ntfs" and p.ntfs is not None and p.start_lba == 2048
        flags = disk.ntfs_volume_flags(f, p.offset, p.ntfs)
    assert flags is not None and not (flags & disk.VOLUME_IS_DIRTY)
    # Set the dirty bit the way NTFS stores it and re-read through the fixup logic.
    data = bytearray(ntfs_disk.read_bytes())
    nb = p.ntfs
    rec_off = p.offset + nb.mft_lcn * nb.cluster + 3 * nb.mft_record_size
    rec = data[rec_off:rec_off + nb.mft_record_size]
    a = struct.unpack_from("<H", rec, 0x14)[0]
    while True:
        t, ln = struct.unpack_from("<II", rec, a)
        if t == 0x70:
            voff = struct.unpack_from("<H", rec, a + 0x14)[0]
            pos = rec_off + a + voff + 0x0A
            assert (pos - rec_off) % 512 < 510  # not on a fixup slot
            struct.pack_into("<H", data, pos, flags | disk.VOLUME_IS_DIRTY)
            break
        a += ln
    assert disk.ntfs_volume_flags(io.BytesIO(bytes(data)), p.offset, nb) & disk.VOLUME_IS_DIRTY


def test_gpt_bitlocker_and_bare_volume():
    gpt = make_mbr([(False, 0xEE, 1, 0xFFFFFFFF)])
    assert disk.read_layout(io.BytesIO(gpt + bytes(4096))).style == "gpt"
    bl = bytearray(512)
    bl[3:11] = b"-FVE-FS-"
    bl[510:512] = b"\x55\xAA"
    lay = disk.read_layout(io.BytesIO(bytes(bl) + bytes(4096)))
    assert lay.style == "none" and lay.partitions[0].fs == "bitlocker"
    parts = disk.read_layout(io.BytesIO(make_mbr([(True, 0x07, 1, 100), (False, 0x42, 101, 100)]) + bytes(512 * 300)))
    assert [p.type_id for p in parts.partitions] == [0x07, 0x42]


def test_hiberfil():
    assert disk.hiberfil_state(b"HIBR" + bytes(100)) == "hibernated"
    assert disk.hiberfil_state(b"wake" + bytes(100)) == "hibernated"
    assert disk.hiberfil_state(bytes(104)) == "clean"
