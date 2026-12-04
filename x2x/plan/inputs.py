"""Inputs for planning: the target image (via wimlib) and an x86 baseline (a collector fixture).

A *fixture* is what tools/collector/Collect-X2XFixture.ps1 produces: an extracted
directory, a .zip, or a split .zip.001/.002/... with hives/saved/* ('reg save'
copies) and manifest.jsonl.gz. The golden-VM fixtures of TR-002 are the x86
baselines (clean install, same build and edition).
"""
from __future__ import annotations

import gzip
import io
import json
import tempfile
import zipfile
from pathlib import Path
from typing import Optional

from x2x.core import wimtool
from x2x.core.wiminfo import read_wim
from x2x.core.rewrite import DictNames
from x2x.hive.regf import Hive
from x2x.plan.files import PathListing


class Fixture:
    """A collector fixture: an extracted directory, a .zip, or split .zip.001/.002/..."""

    def __init__(self, path: str):
        self.path = Path(path)
        self._zip: Optional[zipfile.ZipFile] = None
        self._members: dict[str, str] = {}
        if self.path.is_dir():
            return
        if self.path.name.endswith(".001"):
            stem = self.path.name[:-4]
            parts = sorted(self.path.parent.glob(stem + ".[0-9][0-9][0-9]"))
            data = b"".join(p.read_bytes() for p in parts)
            self._zip = zipfile.ZipFile(io.BytesIO(data))
        else:
            self._zip = zipfile.ZipFile(self.path)
        self._members = {n.replace("\\", "/").lower(): n for n in self._zip.namelist()}

    def names(self) -> list[str]:
        if self._zip is None:
            return [p.relative_to(self.path).as_posix() for p in self.path.rglob("*") if p.is_file()]
        return [n.replace("\\", "/") for n in self._zip.namelist()]

    def read(self, rel: str) -> Optional[bytes]:
        if self._zip is None:
            p = self.path / rel
            return p.read_bytes() if p.is_file() else None
        n = self._members.get(rel.lower())
        return self._zip.read(n) if n is not None else None

    def hive(self, rel: str) -> Optional[Hive]:
        data = self.read(rel)
        return Hive(data, path=f"{self.path}:{rel}") if data is not None else None

    def user_hive(self, classes: bool) -> Optional[Hive]:
        """The first local user's hive (x2xadmin, the lowest RID >= 1000) from 'reg save' output."""
        best = None
        for n in self.names():
            low = n.lower()
            if not low.startswith("hives/saved/hku_s-1-5-21-"):
                continue
            sid = n.split("/")[-1][4:]
            is_classes = sid.lower().endswith("_classes")
            if is_classes != classes:
                continue
            rid = int(sid.removesuffix("_Classes").removesuffix("_classes").rsplit("-", 1)[1])
            if rid >= 1000 and (best is None or rid < best[0]):
                best = (rid, n)
        return self.hive(best[1]) if best else None

    def names_oracle(self, drive: str = "C:") -> Optional[DictNames]:
        raw = self.read("manifest.jsonl.gz")
        if raw is None:
            return None
        tree: dict[str, dict[str, Optional[str]]] = {}
        for line in gzip.decompress(raw).decode("utf-8").splitlines():
            if not line.strip():
                continue
            r = json.loads(line)
            p = r.get("p", "")
            if "t" not in r or p in ("", "\\"):
                continue
            p = p.strip("\\")
            parent, _, leaf = p.rpartition("\\")
            tree.setdefault(drive + ("\\" + parent if parent else ""), {})[leaf] = r.get("sn")
        return DictNames(tree)


def load_image(wim: str, index: int, *, wimlib: Optional[str] = None) -> tuple[PathListing, Hive, Hive]:
    """The target image's listing (with 8.3 names) and its SOFTWARE and SYSTEM hives."""
    listing = PathListing.from_wim(wimtool.list_image(wim, index, wimlib=wimlib))
    with tempfile.TemporaryDirectory(prefix="x2x-image-") as tmp:
        wimtool.extract(wim, index, ["Windows\\System32\\config\\SOFTWARE", "Windows\\System32\\config\\SYSTEM"],
                        tmp, wimlib=wimlib)
        hives = []
        for name in ("SOFTWARE", "SYSTEM"):
            p = Path(tmp, name)
            if not p.is_file():
                raise wimtool.WimError(f"image {index} of {wim} has no Windows\\System32\\config\\{name}")
            hives.append(Hive(p.read_bytes(), path=f"{wim}:{index}:{name}"))
    return listing, hives[0], hives[1]


def load_baseline(path: str) -> tuple[PathListing, Hive, Hive]:
    """An x86 baseline fixture: manifest listing plus 'reg save' SOFTWARE and SYSTEM."""
    f = Fixture(path)
    raw = f.read("manifest.jsonl.gz")
    sw, sy = f.hive("hives/saved/SOFTWARE"), f.hive("hives/saved/SYSTEM")
    if raw is None or sw is None or sy is None:
        raise FileNotFoundError(f"{path}: not a collector fixture (needs manifest.jsonl.gz and hives/saved/SOFTWARE, SYSTEM)")
    return PathListing.from_manifest(raw), sw, sy


def pick_index(wim: str, edition: str) -> int:
    """The amd64 image in `wim` whose edition matches the source's EditionID (ISOs order editions differently)."""
    info = read_wim(wim)
    hits = [im.index for im in info.images if im.arch == "amd64" and (im.edition or "").lower() == edition.lower()]
    if len(hits) != 1:
        have = ", ".join(f"{im.index}={im.edition or '?'}/{im.arch or '?'}" for im in info.images)
        raise ValueError(f"{wim}: {'no' if not hits else 'more than one'} amd64 image with edition {edition!r} "
                         f"({have}); give --index")
    return hits[0]
