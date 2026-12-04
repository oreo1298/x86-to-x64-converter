"""Raw disk / volume inspection (platform-neutral; reads through a file-like object).

Works on a raw image, a Linux block device (/dev/sdX) or a Windows
\\\\.\\PhysicalDriveN handle opened read-only. Everything here is read-only.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import BinaryIO, Optional

SECTOR = 512

MBR_TYPES = {
    0x07: "ntfs/exfat", 0x0B: "fat32", 0x0C: "fat32-lba", 0x0E: "fat16-lba", 0x0F: "extended-lba", 0x05: "extended",
    0x27: "windows-re (hidden ntfs)", 0x42: "ldm (dynamic disk)", 0x82: "linux-swap", 0x83: "linux", 0xEE: "gpt-protective",
    0xEF: "efi-system", 0x17: "hidden ntfs", 0x12: "oem/diagnostic", 0xDE: "dell utility",
}


@dataclass
class Partition:
    index: int                # 1-based, MBR order (logical partitions continue from 5)
    start_lba: int
    sectors: int
    type_id: int
    active: bool
    type_name: str = ""
    fs: Optional[str] = None          # ntfs | bitlocker | fat | unknown
    label_hint: Optional[str] = None
    ntfs: Optional["NtfsBoot"] = None

    @property
    def offset(self) -> int:
        return self.start_lba * SECTOR

    @property
    def size(self) -> int:
        return self.sectors * SECTOR


@dataclass
class DiskLayout:
    style: str                          # mbr | gpt | none
    signature: Optional[int] = None     # MBR disk signature (used by MountedDevices / BCD)
    partitions: list[Partition] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)


@dataclass
class NtfsBoot:
    bytes_per_sector: int
    sectors_per_cluster: int
    total_sectors: int
    mft_lcn: int
    mft_record_size: int
    serial: int

    @property
    def cluster(self) -> int:
        return self.bytes_per_sector * self.sectors_per_cluster


def _pread(f: BinaryIO, off: int, n: int) -> bytes:
    f.seek(off)
    return f.read(n)


def parse_ntfs_boot(b: bytes) -> Optional[NtfsBoot]:
    if len(b) < 512 or b[3:11] != b"NTFS    ":
        return None
    bps, spc = struct.unpack_from("<HB", b, 0x0B)
    if spc > 0x80:                      # encoded as 2^(256-n) for large clusters
        spc = 1 << (256 - spc)
    total, mft, _mftmirr = struct.unpack_from("<QQQ", b, 0x28)
    rec = struct.unpack_from("<b", b, 0x40)[0]
    rec_size = (1 << -rec) if rec < 0 else rec * bps * spc
    serial = struct.unpack_from("<Q", b, 0x48)[0]
    return NtfsBoot(bps, spc, total, mft, rec_size, serial)


def identify_fs(b: bytes) -> str:
    if len(b) < 512:
        return "unknown"
    if b[3:11] == b"-FVE-FS-":
        return "bitlocker"
    if b[3:11] == b"NTFS    ":
        return "ntfs"
    if b[0x52:0x5A] == b"FAT32   " or b[0x36:0x3B] == b"FAT16" or b[0x36:0x3B] == b"FAT12":
        return "fat"
    if b[3:11] == b"EXFAT   ":
        return "exfat"
    return "unknown"


def read_layout(f: BinaryIO) -> DiskLayout:
    mbr = _pread(f, 0, SECTOR)
    if len(mbr) < SECTOR or mbr[510:512] != b"\x55\xAA":
        # A bare volume (partition image) rather than a whole disk?
        fs = identify_fs(mbr)
        if fs in ("ntfs", "bitlocker"):
            p = Partition(1, 0, 0, 0x07, True, "volume image", fs)
            if fs == "ntfs":
                p.ntfs = parse_ntfs_boot(mbr)
                p.sectors = p.ntfs.total_sectors if p.ntfs else 0
            return DiskLayout("none", partitions=[p], problems=["no MBR: treating input as a single volume"])
        return DiskLayout("none", problems=["no MBR signature"])
    entries = [struct.unpack_from("<B3sB3sII", mbr, 446 + 16 * i) for i in range(4)]
    if any(e[2] == 0xEE for e in entries):
        return DiskLayout("gpt", problems=["GPT disk (protective MBR)"])
    # A boot sector of a bare NTFS volume also ends in 55AA: detect that.
    if identify_fs(mbr) in ("ntfs", "bitlocker"):
        fs = identify_fs(mbr)
        p = Partition(1, 0, 0, 0x07, True, "volume image", fs)
        if fs == "ntfs":
            p.ntfs = parse_ntfs_boot(mbr)
            p.sectors = p.ntfs.total_sectors if p.ntfs else 0
        return DiskLayout("none", partitions=[p], problems=["no partition table: treating input as a single volume"])
    lay = DiskLayout("mbr", signature=struct.unpack_from("<I", mbr, 440)[0])
    idx = 0
    for boot, _chs1, ptype, _chs2, lba, count in entries:
        idx += 1
        if ptype == 0 or count == 0:
            continue
        if ptype in (0x05, 0x0F, 0x85):
            lay.partitions.extend(_read_ebr_chain(f, lba, lay))
            continue
        lay.partitions.append(Partition(idx, lba, count, ptype, boot == 0x80, MBR_TYPES.get(ptype, hex(ptype))))
    for p in lay.partitions:
        bs = _pread(f, p.offset, SECTOR)
        p.fs = identify_fs(bs)
        if p.fs == "ntfs":
            p.ntfs = parse_ntfs_boot(bs)
    if sum(1 for p in lay.partitions if p.active) > 1:
        lay.problems.append("more than one active partition")
    return lay


def _read_ebr_chain(f: BinaryIO, ext_start: int, lay: DiskLayout) -> list[Partition]:
    out = []
    ebr_lba = ext_start
    n = 5
    for _ in range(128):
        ebr = _pread(f, ebr_lba * SECTOR, SECTOR)
        if len(ebr) < SECTOR or ebr[510:512] != b"\x55\xAA":
            lay.problems.append(f"bad EBR at LBA {ebr_lba}")
            break
        e1 = struct.unpack_from("<B3sB3sII", ebr, 446)
        e2 = struct.unpack_from("<B3sB3sII", ebr, 462)
        if e1[2] and e1[5]:
            out.append(Partition(n, ebr_lba + e1[4], e1[5], e1[2], e1[0] == 0x80, MBR_TYPES.get(e1[2], hex(e1[2]))))
            n += 1
        if not e2[2] or not e2[5]:
            break
        ebr_lba = ext_start + e2[4]
    return out


# ---------------------------------------------------------------------------
# NTFS $Volume dirty bit (MFT record 3, $VOLUME_INFORMATION attribute 0x70)
# ---------------------------------------------------------------------------

VOLUME_IS_DIRTY = 0x0001


def _apply_fixups(rec: bytearray, bps: int) -> bool:
    usa_off, usa_count = struct.unpack_from("<HH", rec, 4)
    if usa_count < 1 or usa_off + 2 * usa_count > len(rec):
        return False
    usn = rec[usa_off:usa_off + 2]
    for i in range(1, usa_count):
        end = i * bps - 2
        if end + 2 > len(rec):
            break
        if rec[end:end + 2] != usn:
            return False
        rec[end:end + 2] = rec[usa_off + 2 * i:usa_off + 2 * i + 2]
    return True


def ntfs_volume_flags(f: BinaryIO, part_offset: int, nb: NtfsBoot) -> Optional[int]:
    """Return $Volume flags (VOLUME_IS_DIRTY = 1), or None if it can't be read."""
    rec_off = part_offset + nb.mft_lcn * nb.cluster + 3 * nb.mft_record_size
    rec = bytearray(_pread(f, rec_off, nb.mft_record_size))
    if rec[:4] != b"FILE" or not _apply_fixups(rec, nb.bytes_per_sector):
        return None
    a = struct.unpack_from("<H", rec, 0x14)[0]
    while a + 8 <= len(rec):
        atype, alen = struct.unpack_from("<II", rec, a)
        if atype == 0xFFFFFFFF or alen == 0:
            break
        if atype == 0x70 and rec[a + 8] == 0:  # resident
            vlen, voff = struct.unpack_from("<IH", rec, a + 0x10)
            v = rec[a + voff:a + voff + vlen]
            if len(v) >= 12:
                return struct.unpack_from("<H", v, 0x0A)[0]
            return None
        a += alen
    return None


def hiberfil_state(head: bytes) -> str:
    """Classify the first bytes of hiberfil.sys: 'hibernated', 'clean', or 'unknown'."""
    sig = head[:4].lower()
    if sig in (b"hibr", b"wake", b"rstr"):
        return "hibernated"
    if len(head) >= 4 and head[:4] == b"\0\0\0\0":
        return "clean"
    return "unknown"
