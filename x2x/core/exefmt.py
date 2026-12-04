"""Executable format detection: what can run on x64 Windows and what can't.

Classifies by header (never by extension alone, except .COM which has no header):
  pe32 (x86 / other machines), pe32+ (x64 / other), ne (16-bit Windows),
  le/lx (VxD / OS/2), mz (DOS-only), com (DOS .COM), not_exe.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Optional

IMAGE_FILE_MACHINE = {0x14C: "i386", 0x8664: "amd64", 0x1C0: "arm", 0x1C4: "armnt", 0xAA64: "arm64", 0x200: "ia64", 0: "unknown"}
SUBSYSTEMS = {1: "native", 2: "windows_gui", 3: "windows_cui", 5: "os2_cui", 7: "posix_cui", 9: "windows_ce_gui",
              10: "efi_application", 11: "efi_boot_service_driver", 12: "efi_runtime_driver", 14: "xbox", 16: "windows_boot_application"}
COMIMAGE_FLAGS_ILONLY = 0x1
COMIMAGE_FLAGS_32BITREQUIRED = 0x2
COMIMAGE_FLAGS_32BITPREFERRED = 0x20000

HEADER_BYTES = 4096


@dataclass
class ExeInfo:
    kind: str                         # pe | ne | le | lx | mz | com | not_exe
    machine: Optional[str] = None     # for pe
    pe_plus: bool = False
    is_dll: bool = False
    subsystem: Optional[str] = None
    clr: bool = False
    clr_flags: Optional[int] = None   # COR20 header flags, if readable within the header bytes
    notes: list[str] = field(default_factory=list)

    @property
    def runs_on_x64(self) -> Optional[bool]:
        """True = runs on x64 Windows (natively or WOW64); False = can't; None = n/a."""
        if self.kind in ("ne", "le", "lx", "mz", "com"):
            return False
        if self.kind != "pe":
            return None
        if self.subsystem == "native" and self.machine == "i386":
            return False  # 32-bit kernel driver / native app
        return self.machine in ("i386", "amd64") or (self.clr and self.is_il_only_anycpu)

    @property
    def is_il_only_anycpu(self) -> bool:
        f = self.clr_flags or 0
        return bool(f & COMIMAGE_FLAGS_ILONLY) and not (f & COMIMAGE_FLAGS_32BITREQUIRED)

    @property
    def is_16bit(self) -> bool:
        return self.kind in ("ne", "mz", "com")


def _rva_to_off(sections: list[tuple[int, int, int, int]], rva: int) -> Optional[int]:
    for va, vsize, raw, rsize in sections:
        if va <= rva < va + max(vsize, rsize):
            return raw + (rva - va)
    return None


def classify(head: bytes, name: str = "", full: Optional[bytes] = None) -> ExeInfo:
    """Classify from the first bytes of a file (>= 4096 recommended). `full` (optional,
    whole file) lets us read the CLR header flags when they lie past the header."""
    lower = name.lower()
    if len(head) < 2 or head[:2] not in (b"MZ", b"ZM"):
        if lower.endswith(".com") and len(head) > 0:
            return ExeInfo("com")
        return ExeInfo("not_exe")
    if len(head) < 0x40:
        return ExeInfo("mz", notes=["truncated header"])
    e_lfanew = struct.unpack_from("<I", head, 0x3C)[0]
    reloc_off = struct.unpack_from("<H", head, 0x18)[0]
    buf = full if full is not None else head
    # DOS-only MZ files commonly have e_lfarlc < 0x40, and e_lfanew is then garbage.
    if e_lfanew < 0x40 or e_lfanew + 4 > len(buf):
        if e_lfanew + 4 > len(buf) and full is None and reloc_off >= 0x40 and e_lfanew < 0x10000000:
            return ExeInfo("mz", notes=["new-exe header beyond the bytes read; treated as DOS"])
        return ExeInfo("mz")
    sig = buf[e_lfanew:e_lfanew + 4]
    if sig == b"PE\0\0":
        return _pe(buf, e_lfanew)
    sig2 = buf[e_lfanew:e_lfanew + 2]
    if sig2 == b"NE":
        return ExeInfo("ne")
    if sig2 == b"LE":
        return ExeInfo("le")
    if sig2 == b"LX":
        return ExeInfo("lx")
    return ExeInfo("mz")


def _pe(b: bytes, off: int) -> ExeInfo:
    if off + 24 > len(b):
        return ExeInfo("pe", notes=["truncated PE header"])
    machine, nsec, _, _, _, opt_size, chars = struct.unpack_from("<HHIIIHH", b, off + 4)
    opt = off + 24
    info = ExeInfo("pe", machine=IMAGE_FILE_MACHINE.get(machine, hex(machine)), is_dll=bool(chars & 0x2000))
    if opt + 2 > len(b):
        return info
    magic = struct.unpack_from("<H", b, opt)[0]
    info.pe_plus = magic == 0x20B
    if opt + 70 <= len(b):
        info.subsystem = SUBSYSTEMS.get(struct.unpack_from("<H", b, opt + 68)[0], "other")
    dd = opt + (112 if info.pe_plus else 96)
    clr_dd = dd + 14 * 8
    if clr_dd + 8 <= len(b):
        rva, size = struct.unpack_from("<II", b, clr_dd)
        if rva and size:
            info.clr = True
            sec_tab = opt + opt_size
            sections = []
            for i in range(nsec):
                s = sec_tab + 40 * i
                if s + 40 > len(b):
                    break
                vsize, va, rsize, raw = struct.unpack_from("<IIII", b, s + 8)
                sections.append((va, vsize, raw, rsize))
            fo = _rva_to_off(sections, rva)
            if fo is not None and fo + 20 <= len(b):
                info.clr_flags = struct.unpack_from("<I", b, fo + 16)[0]
    return info


def classify_file(path: str, read_full_limit: int = 8 << 20) -> ExeInfo:
    with open(path, "rb") as f:
        head = f.read(HEADER_BYTES)
        info = classify(head, path)
        if info.kind == "pe" and info.clr and info.clr_flags is None:
            f.seek(0)
            full = f.read(read_full_limit)
            info = classify(head, path, full)
        if info.kind == "mz" and "beyond" in " ".join(info.notes):
            f.seek(0)
            full = f.read(read_full_limit)
            info = classify(full[:HEADER_BYTES], path, full)
    return info


# ---------------------------------------------------------------------------
# Tiny synthetic builders (tests and corpus generation)
# ---------------------------------------------------------------------------

def build_mz_dos() -> bytes:
    h = bytearray(64)
    h[0:2] = b"MZ"
    struct.pack_into("<HHHHHHHHHHHHH", h, 2, 0x40, 1, 0, 4, 0, 0xFFFF, 0, 0xB8, 0, 0, 0, 0x1C, 0)  # e_lfarlc=0x1C
    return bytes(h) + b"\xB4\x4C\xCD\x21"  # mov ah,4Ch; int 21h


def build_ne() -> bytes:
    h = bytearray(0x80)
    h[0:2] = b"MZ"
    struct.pack_into("<H", h, 0x18, 0x40)
    struct.pack_into("<I", h, 0x3C, 0x40)
    h[0x40:0x42] = b"NE"
    return bytes(h) + bytes(64)


def build_pe(machine: int = 0x14C, pe_plus: bool = False, subsystem: int = 2, dll: bool = False,
             clr_flags: Optional[int] = None) -> bytes:
    b = bytearray(1024)
    b[0:2] = b"MZ"
    struct.pack_into("<H", b, 0x18, 0x40)
    struct.pack_into("<I", b, 0x3C, 0x80)
    b[0x80:0x84] = b"PE\0\0"
    opt_size = 240 if pe_plus else 224
    chars = 0x0102 | (0x2000 if dll else 0)
    struct.pack_into("<HHIIIHH", b, 0x84, machine, 1, 0, 0, 0, opt_size, chars)
    opt = 0x98
    struct.pack_into("<H", b, opt, 0x20B if pe_plus else 0x10B)
    struct.pack_into("<H", b, opt + 68, subsystem)
    sec = opt + opt_size
    struct.pack_into("<8sIIII", b, sec, b".text", 0x200, 0x1000, 0x200, 0x200)
    if clr_flags is not None:
        dd = opt + (112 if pe_plus else 96)
        struct.pack_into("<II", b, dd + 14 * 8, 0x1000, 72)
        struct.pack_into("<IHHIII", b, 0x200, 72, 2, 5, 0, 0, clr_flags)  # cb, major, minor, metadata rva/size, flags
    return bytes(b)
