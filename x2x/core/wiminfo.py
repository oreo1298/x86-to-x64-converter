"""Read a WIM/ESD header and its XML image descriptions (stdlib only, read-only).

Used to check a target install.wim/esd before anything is applied: architecture,
edition, build, size. Applying images is wimlib's job (DECISIONS.md D-004).
"""
from __future__ import annotations

import struct
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import Optional

WIM_TAG = b"MSWIM\0\0\0"
ARCH = {0: "x86", 5: "arm", 6: "ia64", 9: "amd64", 12: "arm64"}


@dataclass
class WimImage:
    index: int
    name: str = ""
    edition: str = ""
    arch: Optional[str] = None
    build: Optional[int] = None
    spbuild: Optional[int] = None
    product_name: str = ""
    installation_type: str = ""
    languages: list[str] = field(default_factory=list)
    total_bytes: Optional[int] = None


@dataclass
class WimInfo:
    path: str
    version: int
    flags: int
    image_count: int
    part: int
    total_parts: int
    images: list[WimImage]
    esd: bool = False

    def for_edition(self, edition: str) -> list[int]:
        """Indexes of the amd64 images whose EDITIONID matches (ISOs order editions differently)."""
        e = (edition or "").lower()
        return [im.index for im in self.images if im.arch == "amd64" and (im.edition or "").lower() == e]

    def image(self, index: int) -> Optional[WimImage]:
        return next((i for i in self.images if i.index == index), None)


def _reshdr(b: bytes, off: int) -> tuple[int, int, int, int]:
    size_flags, offset, orig = struct.unpack_from("<QQQ", b, off)
    return size_flags & 0x00FFFFFFFFFFFFFF, size_flags >> 56, offset, orig


def read_wim(path: str) -> WimInfo:
    with open(path, "rb") as f:
        hdr = f.read(208)
        if len(hdr) < 208 or hdr[:8] != WIM_TAG:
            raise ValueError(f"{path}: not a WIM/ESD file (or an encrypted ESD)")
        _size, version, flags, _chunk = struct.unpack_from("<IIII", hdr, 8)
        part, total_parts, count = struct.unpack_from("<HHI", hdr, 0x28)
        xsize, _xflags, xoff, _xorig = _reshdr(hdr, 0x48)
        f.seek(xoff)
        raw = f.read(xsize)
    text = raw.decode("utf-16-le", "replace").lstrip("﻿")
    root = ET.fromstring(text)
    images = []
    for im in root.findall("IMAGE"):
        w = WimImage(int(im.get("INDEX", "0")))
        w.name = (im.findtext("NAME") or "").strip()
        tb = im.findtext("TOTALBYTES")
        w.total_bytes = int(tb) if tb and tb.isdigit() else None
        win = im.find("WINDOWS")
        if win is not None:
            a = win.findtext("ARCH")
            w.arch = ARCH.get(int(a), a) if a and a.isdigit() else a
            w.edition = (win.findtext("EDITIONID") or "").strip()
            w.product_name = (win.findtext("PRODUCTNAME") or "").strip()
            w.installation_type = (win.findtext("INSTALLATIONTYPE") or "").strip()
            b, sp = win.findtext("VERSION/BUILD"), win.findtext("VERSION/SPBUILD")
            w.build = int(b) if b and b.isdigit() else None
            w.spbuild = int(sp) if sp and sp.isdigit() else None
            w.languages = [x.text or "" for x in win.findall("LANGUAGES/LANGUAGE")]
        images.append(w)
    return WimInfo(path, version, flags, count, part, total_parts, sorted(images, key=lambda i: i.index),
                   esd=path.lower().endswith(".esd"))


# Windows 10 2004..22H2 share one code base (19041) and differ by an enablement
# package; images often report 19041 with the UBR in SPBUILD.
VB_FAMILY = range(19041, 19046)


def comparable_build(build: Optional[int], ubr: Optional[int]) -> tuple[int, int]:
    if build in VB_FAMILY:
        return 19041, ubr or 0
    return build or 0, ubr or 0
