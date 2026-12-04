"""Transaction-log replay for dirty hives (.LOG1/.LOG2/.LOG, old and new formats).

Follows the recovery rules in Suhanov's regf specification ("Format of
transaction log files", "Multiple transaction log files"):

- New format (Windows 8.1+, what Windows 10 writes): HvLE log entries,
  each protected by two Marvin32 hashes. With a valid primary base block,
  entries from both logs are applied in sequence-number order, starting at the
  log base block's sequence number, and recovery stops at the first gap or bad
  entry. With an invalid primary base block, only the log with the latest
  entries is used and the base block is restored from it.
- Old format (DIRT dirty vector + 512-byte pages): applied when the log's base
  block timestamp matches the primary's.

UNTESTED on real dirty hives until fixtures with VSS raw copies arrive
(TR-002). Synthetic round-trip tests only exercise our own encoder.
"""
from __future__ import annotations

import os
import struct
from dataclasses import dataclass, field
from typing import Optional

from x2x.hive.regf import BASE_BLOCK_SIZE, BaseBlock, HiveError, base_block_checksum

MARVIN_SEED_REGISTRY = bytes.fromhex("82EF4D887A4E55C5")


def _rol(x: int, n: int) -> int:
    return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF


def marvin32(data: bytes, seed: bytes = MARVIN_SEED_REGISTRY) -> bytes:
    """Marvin32 MAC (SymCrypt). Returns 8 bytes: s0 then s1, little-endian."""
    s0, s1 = struct.unpack("<II", seed)
    m = memoryview(data)
    n = len(m) // 4

    def block(a: int, b: int) -> tuple[int, int]:
        b ^= a; a = _rol(a, 20)
        a = (a + b) & 0xFFFFFFFF; b = _rol(b, 9)
        b ^= a; a = _rol(a, 27)
        a = (a + b) & 0xFFFFFFFF; b = _rol(b, 19)
        return a, b

    for (w,) in struct.iter_unpack("<I", m[:n * 4]):
        s0 = (s0 + w) & 0xFFFFFFFF
        s0, s1 = block(s0, s1)
    tail = bytes(m[n * 4:])
    t = len(tail)
    if t == 0:
        tmp = 0x80
    elif t == 1:
        tmp = 0x8000 | tail[0]
    elif t == 2:
        tmp = 0x800000 | struct.unpack("<H", tail)[0]
    else:
        tmp = struct.unpack("<H", tail[:2])[0] | (tail[2] << 16) | 0x80000000
    s0 = (s0 + tmp) & 0xFFFFFFFF
    s0, s1 = block(s0, s1)
    s0, s1 = block(s0, s1)
    return struct.pack("<II", s0, s1)


@dataclass
class LogEntry:
    seq: int
    hbins_size: int
    flags: int
    pages: list[tuple[int, bytes]]   # (offset relative to hive bins, data)


@dataclass
class LogFile:
    path: str
    base: Optional[BaseBlock]
    fmt: str                      # "new", "old", "invalid", "empty"
    entries: list[LogEntry] = field(default_factory=list)
    old_pages: list[tuple[int, bytes]] = field(default_factory=list)
    problem: Optional[str] = None


@dataclass
class RecoveryInfo:
    applied: list[tuple[str, int]] = field(default_factory=list)   # (log path, seq) for new format
    old_format_log: Optional[str] = None
    base_from_log: bool = False
    final_seq: Optional[int] = None
    notes: list[str] = field(default_factory=list)


def _parse_log_base(b: bytes) -> Optional[BaseBlock]:
    if len(b) < 512 or b[:4] != b"regf":
        return None
    padded = b[:512] + bytes(BASE_BLOCK_SIZE - 512)
    bb = BaseBlock.parse(padded)
    if struct.unpack_from("<I", padded, 0x1FC)[0] != base_block_checksum(padded):
        return None
    return bb


def parse_log(path: str, data: bytes) -> LogFile:
    if not data:
        return LogFile(path, None, "empty")
    base = _parse_log_base(data)
    if base is None:
        return LogFile(path, None, "invalid", problem="bad base block")
    if base.seq1 != base.seq2:
        return LogFile(path, base, "invalid", problem="log base block sequence numbers differ")
    if base.file_type == 6:
        lf = LogFile(path, base, "new")
        pos = 512
        while pos + 40 <= len(data):
            if data[pos:pos + 4] != b"HvLE":
                break
            size, flags, seq, hbsize, npages = struct.unpack_from("<IIIII", data, pos + 4)
            if size < 40 or size % 512 or pos + size > len(data) or hbsize % 4096:
                lf.problem = f"bad entry header at {pos}"
                break
            h1, h2 = data[pos + 24:pos + 32], data[pos + 32:pos + 40]
            if marvin32(data[pos:pos + 32]) != h2 or marvin32(data[pos + 40:pos + size]) != h1:
                lf.problem = f"hash mismatch at {pos} (seq {seq})"
                break
            refs = [struct.unpack_from("<II", data, pos + 40 + 8 * i) for i in range(npages)]
            p = pos + 40 + 8 * npages
            pages = []
            for off, psz in refs:
                pages.append((off, data[p:p + psz]))
                p += psz
            lf.entries.append(LogEntry(seq, hbsize, flags, pages))
            pos += size
        return lf
    if base.file_type in (1, 2):
        lf = LogFile(path, base, "old")
        sector = 512 * max(1, base.clustering)
        if data[sector:sector + 4] != b"DIRT":
            lf.fmt, lf.problem = "invalid", "no DIRT vector"
            return lf
        nbits = base.hbins_size // 512
        bitmap = data[sector + 4:sector + 4 + (nbits + 7) // 8]
        pstart = sector + 4 + len(bitmap)
        pstart = -(-pstart // 512) * 512
        k = 0
        for bit in range(nbits):
            if bitmap[bit // 8] >> (bit % 8) & 1:
                lf.old_pages.append((bit * 512, data[pstart + 512 * k:pstart + 512 * (k + 1)]))
                k += 1
        return lf
    return LogFile(path, base, "invalid", problem=f"unknown log file type {base.file_type}")


def _apply_pages(buf: bytearray, hbins_size: int, pages) -> None:
    need = BASE_BLOCK_SIZE + hbins_size
    if len(buf) < need:
        buf.extend(bytes(need - len(buf)))
    for off, data in pages:
        a = BASE_BLOCK_SIZE + off
        buf[a:a + len(data)] = data


def find_logs(primary_path: str) -> list[str]:
    d, n = os.path.split(primary_path)
    out = []
    try:
        names = {x.upper(): x for x in os.listdir(d or ".")}
    except OSError:
        return out
    for suf in (".LOG1", ".LOG2", ".LOG"):
        real = names.get((n + suf).upper())
        if real:
            out.append(os.path.join(d, real))
    return out


def recover(primary_path: str, data: bytes, log_paths: Optional[list[str]] = None) -> tuple[bytes, RecoveryInfo]:
    """Return (clean hive bytes, info). Raises HiveError if the hive can't be made clean."""
    info = RecoveryInfo()
    buf = bytearray(data)
    primary_valid = len(buf) >= BASE_BLOCK_SIZE and buf[:4] == b"regf" and \
        struct.unpack_from("<I", buf, 0x1FC)[0] == base_block_checksum(bytes(buf[:BASE_BLOCK_SIZE]))
    pbase = BaseBlock.parse(bytes(buf[:BASE_BLOCK_SIZE])) if buf[:4] == b"regf" else None
    if primary_valid and pbase is not None and not pbase.is_dirty:
        return bytes(buf), info

    paths = log_paths if log_paths is not None else find_logs(primary_path)
    logs = []
    for p in paths:
        with open(p, "rb") as f:
            logs.append(parse_log(p, f.read()))
    for lf in logs:
        if lf.problem:
            info.notes.append(f"{os.path.basename(lf.path)}: {lf.problem}")

    new_logs = [lf for lf in logs if lf.fmt == "new" and lf.entries]
    old_logs = [lf for lf in logs if lf.fmt == "old"]

    if new_logs:
        if not primary_valid:
            best = max(new_logs, key=lambda lf: lf.entries[-1].seq)
            assert best.base is not None
            # restore base block from the log (first 512 bytes), file type back to primary
            buf[:512] = best.base.raw[:512]
            struct.pack_into("<I", buf, 0x1C, 0)
            info.base_from_log = True
            chosen = [best]
        else:
            chosen = sorted(new_logs, key=lambda lf: lf.entries[0].seq)
        assert pbase is not None or info.base_from_log
        min_seq = pbase.seq2 if (pbase is not None and primary_valid) else 0
        start_candidates = [lf.base.seq1 for lf in chosen if lf.base is not None and lf.base.seq1 >= min_seq]
        if not start_candidates:
            raise HiveError("transaction logs don't start at or after the primary's sequence number")
        expected = min(start_candidates)
        entries = {}
        for lf in chosen:
            for e in lf.entries:
                entries.setdefault(e.seq, (lf.path, e))
        last = None
        flags = struct.unpack_from("<I", buf, 0x90)[0]
        while expected in entries:
            path, e = entries[expected]
            _apply_pages(buf, e.hbins_size, e.pages)
            struct.pack_into("<I", buf, 0x28, e.hbins_size)
            flags = (flags & ~1) | (e.flags & 1)
            info.applied.append((path, e.seq))
            last = e.seq
            expected += 1
        if last is None:
            raise HiveError("no applicable log entries for a dirty hive")
        struct.pack_into("<I", buf, 0x90, flags)
        struct.pack_into("<II", buf, 4, last, last)
        info.final_seq = last
    elif old_logs and pbase is not None:
        lf = next((l for l in old_logs if l.base is not None and l.base.timestamp == pbase.timestamp), None)
        if lf is None:
            raise HiveError("old-format log doesn't match the primary (timestamp)")
        assert lf.base is not None
        _apply_pages(buf, lf.base.hbins_size, lf.old_pages)
        struct.pack_into("<I", buf, 0x28, lf.base.hbins_size)
        s = max(pbase.seq1, pbase.seq2)
        struct.pack_into("<II", buf, 4, s, s)
        info.old_format_log = lf.path
        info.final_seq = s
    else:
        raise HiveError("hive is dirty and no usable transaction log was found")

    struct.pack_into("<I", buf, 0x1FC, base_block_checksum(bytes(buf[:BASE_BLOCK_SIZE])))
    return bytes(buf), info


def make_log_entry(seq: int, hbins_size: int, pages: list[tuple[int, bytes]], flags: int = 0) -> bytes:
    """Encode one new-format log entry (used by tests and by our own safe-write path)."""
    refs = b"".join(struct.pack("<II", off, len(d)) for off, d in pages)
    body = refs + b"".join(d for _, d in pages)
    size = -(-(40 + len(body)) // 512) * 512
    body = body + bytes(size - 40 - len(body))
    h1 = marvin32(body)
    head = b"HvLE" + struct.pack("<IIIII", size, flags, seq, hbins_size, len(pages)) + h1
    h2 = marvin32(head)
    return head + h2 + body
