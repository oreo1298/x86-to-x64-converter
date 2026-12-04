"""File relocation planner (DESIGN §7.1, x2x/data/file-rules.json).

Decides, for every entry of the x86 installation's volume that the x64 image
would collide with, where it goes:

1. Top-level entries the image also has (Windows, Program Files, ProgramData,
   Users, ...) are moved aside, whole, to `$X2X\\preserved` (a rename: nothing is
   copied or lost). Everything else at the root stays where it is.
2. The image is applied (M4).
3. Out of `preserved`, what isn't Windows' is carried back, following the rules:
   third-party programs to `Program Files (x86)`, System32 files to SysWOW64,
   profiles and ProgramData to the same paths, and so on.

"Windows'" is decided per entry: present in the x86 baseline manifest (a clean
install of the same build) at the source path, or present in the x64 image at
the destination (or, for relocations, at the source path too, e.g. a native
x64 `Program Files\\Internet Explorer`). Without a baseline the image alone
decides: x86-only Windows files then get carried as harmless extras.

Nothing is decided by guessing: every carry, set-aside, leftover and conflict is
in the result, sorted, so plans diff.
"""
from __future__ import annotations

import gzip
import json
import os
import pkgutil
from dataclasses import dataclass, field
from typing import Iterable, Optional, Protocol

from x2x.hive.regf import name_key

PRESERVED = "$X2X\\preserved"
SET_ASIDE = "$X2X\\image-set-aside"
OS_FILES = ("pagefile.sys", "swapfile.sys", "hiberfil.sys")
LEFT_SAMPLE = 20


# ---------------------------------------------------------------------------
# Listings
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Entry:
    name: str
    is_dir: bool
    is_link: bool = False
    size: int = 0
    short: Optional[str] = None


def _key(path: str) -> str:
    return name_key(path.strip("\\"))


def _join(a: str, b: str) -> str:
    return f"{a}\\{b}" if a else b


class Listing(Protocol):
    def children(self, rel: str) -> Optional[dict[str, Entry]]:
        """{name_key: Entry} of a directory (volume-relative, '' = root); None if not a directory."""


class _Base:
    def children(self, rel: str) -> Optional[dict[str, Entry]]:  # pragma: no cover - interface
        raise NotImplementedError

    def get(self, rel: str) -> Optional[Entry]:
        rel = rel.strip("\\")
        parent, _, leaf = rel.rpartition("\\")
        kids = self.children(parent)
        return kids.get(name_key(leaf)) if kids is not None else None

    def has(self, rel: str) -> bool:
        return self.get(rel) is not None


class PathListing(_Base):
    """From (path, is_dir, size, short) records: a WIM listing, a fixture manifest, tests."""

    def __init__(self, entries: Iterable):
        self.dirs: dict[str, dict[str, Entry]] = {"": {}}
        for rec in entries:
            path, is_dir = rec[0], rec[1]
            size = rec[2] if len(rec) > 2 else 0
            short = rec[3] if len(rec) > 3 else None
            is_link = rec[4] if len(rec) > 4 else False
            path = path.strip("\\")
            if not path:
                continue
            parts = path.split("\\")
            for i in range(len(parts) - 1):              # parents are directories
                pk = _key("\\".join(parts[:i]))
                kids = self.dirs.setdefault(pk, {})
                kids.setdefault(name_key(parts[i]), Entry(parts[i], True))
                self.dirs.setdefault(_key("\\".join(parts[:i + 1])), {})
            parent = _key("\\".join(parts[:-1]))
            self.dirs.setdefault(parent, {})[name_key(parts[-1])] = Entry(parts[-1], is_dir, is_link, size, short)
            if is_dir and not is_link:
                self.dirs.setdefault(_key(path), {})

    def children(self, rel: str) -> Optional[dict[str, Entry]]:
        return self.dirs.get(_key(rel))

    @classmethod
    def from_wim(cls, entries) -> "PathListing":
        return cls((e.path, e.is_dir and not e.is_reparse, e.size, e.short, e.is_reparse) for e in entries)

    @classmethod
    def from_manifest(cls, raw: bytes) -> "PathListing":
        """A collector fixture's manifest.jsonl.gz (the x86 baseline)."""
        recs = []
        for line in gzip.decompress(raw).decode("utf-8").splitlines():
            if not line.strip():
                continue
            r = json.loads(line)
            p = r.get("p", "").strip("\\")
            if not p or "t" not in r:
                continue
            recs.append((p, r["t"] == "d" and not r.get("rt"), r.get("s", 0), r.get("sn"), bool(r.get("rt"))))
        return cls(recs)


class ViewListing(_Base):
    """The source volume through a SourceView (never follows links)."""

    def __init__(self, view):
        self.view = view
        self._cache: dict[str, Optional[dict[str, Entry]]] = {}

    def children(self, rel: str) -> Optional[dict[str, Entry]]:
        k = _key(rel)
        if k in self._cache:
            return self._cache[k]
        out: Optional[dict[str, Entry]] = None
        real = self.view.real(rel) if rel else self.view.real("")
        if real is not None and os.path.isdir(real) and not os.path.islink(real):
            out = {}
            for n in self.view.listdir(rel):
                p = os.path.join(real, n)
                link = os.path.islink(p)
                isdir = os.path.isdir(p) and not link
                try:
                    size = 0 if isdir else os.lstat(p).st_size
                except OSError:
                    size = 0
                out[name_key(n)] = Entry(n, isdir, link, size)
        self._cache[k] = out
        return out

    def short(self, rel: str) -> Optional[str]:
        return self.view.short_name(rel)


class ListingNames:
    """NameOracle (x2x/core/rewrite.py) over a Listing: long and 8.3 names of a directory, by absolute path."""

    def __init__(self, listing: Listing, drive: str = "C:"):
        self.listing = listing
        self.drive = drive.upper()

    def entries(self, dir_abs: str):
        d = dir_abs.replace("/", "\\").rstrip("\\")
        if d[:2].upper() != self.drive:
            return None
        kids = self.listing.children(d[2:].strip("\\"))
        return None if kids is None else [(e.name, e.short) for e in kids.values()]


# ---------------------------------------------------------------------------
# Rules
# ---------------------------------------------------------------------------

KINDS = ("relocate", "merge", "never", "replace")


@dataclass(frozen=True)
class FileRule:
    path: str
    kind: str
    to: Optional[str] = None
    how: str = "copy"
    why: str = ""


class FileRules:
    def __init__(self, rules: Iterable[FileRule]):
        self.by_path: dict[str, FileRule] = {}
        for r in rules:
            if r.kind not in KINDS:
                raise ValueError(f"file rule {r.path}: unknown rule {r.kind!r}")
            if r.how not in ("rename", "copy"):
                raise ValueError(f"file rule {r.path}: unknown how {r.how!r}")
            k = _key(r.path)
            if k in self.by_path:
                raise ValueError(f"file rule {r.path}: duplicate")
            self.by_path[k] = r
        self._prefixes = {k.rsplit("\\", i)[0] for k in self.by_path for i in range(1, k.count("\\") + 1)}

    @classmethod
    def load(cls, data: Optional[dict] = None) -> "FileRules":
        if data is None:
            raw = pkgutil.get_data("x2x", "data/file-rules.json")
            if raw is None:
                raise FileNotFoundError("x2x/data/file-rules.json")
            data = json.loads(raw.decode("utf-8"))
        return cls(FileRule(r["path"], r["rule"], r.get("to"), r.get("how", "copy"), r.get("why", ""))
                   for r in data["rules"])

    def match(self, path: str) -> Optional[FileRule]:
        parts = path.strip("\\").split("\\")
        for n in range(len(parts), 0, -1):
            r = self.by_path.get(_key("\\".join(parts[:n])))
            if r is not None:
                return r
        return None

    def exact(self, path: str) -> Optional[FileRule]:
        return self.by_path.get(_key(path))

    def has_nested(self, path: str) -> bool:
        """Is there a rule strictly below `path`?"""
        return _key(path) in self._prefixes


# ---------------------------------------------------------------------------
# Result
# ---------------------------------------------------------------------------

@dataclass
class Carry:
    src: str                  # path on the source as the x86 installation knew it
    dst: str                  # final path on the converted volume
    how: str                  # rename | copy
    why: str
    is_dir: bool
    size: int = 0             # bytes copied (copy only)
    short: Optional[str] = None   # source 8.3 name to restore after a rename (D-005)
    replaces: bool = False    # the image's entry at dst was set aside first

    @property
    def from_path(self) -> str:
        """Where the entry is when the carry runs (inside preserved)."""
        return f"{PRESERVED}\\{self.src}"

    def as_dict(self) -> dict:
        d = {"src": self.src, "dst": self.dst, "how": self.how, "kind": "dir" if self.is_dir else "file",
             "why": self.why}
        if self.how == "copy":
            d["bytes"] = self.size
        if self.short:
            d["short"] = self.short
        if self.replaces:
            d["replaces_image_entry"] = True
        return d


@dataclass
class FilePlan:
    mode: str
    moved_aside: list[str] = field(default_factory=list)
    os_files: list[str] = field(default_factory=list)
    set_aside: list[str] = field(default_factory=list)
    carries: list[Carry] = field(default_factory=list)
    left: list[dict] = field(default_factory=list)
    windows_owned: dict[str, int] = field(default_factory=dict)
    conflicts: list[dict] = field(default_factory=list)
    drive: str = "C:"

    def relocations(self) -> dict[str, str]:
        """{absolute source path: absolute destination} for every carry whose path changes (for the rewriter)."""
        return {f"{self.drive}\\{c.src}": f"{self.drive}\\{c.dst}" for c in self.carries
                if c.src.lower() != c.dst.lower()}

    def as_dict(self) -> dict:
        left_by: dict[str, dict] = {}
        for item in self.left:
            g = left_by.setdefault(item["reason"], {"count": 0, "paths": []})
            g["count"] += 1
            if len(g["paths"]) < LEFT_SAMPLE:
                g["paths"].append(item["path"])
        return {
            "mode": self.mode,
            "moved_aside": self.moved_aside,
            "os_files_deleted": self.os_files,
            "image_set_aside": self.set_aside,
            "carries": [c.as_dict() for c in self.carries],
            "left_in_preserved": dict(sorted(left_by.items())),
            "windows_owned_skipped": dict(sorted(self.windows_owned.items())),
            "conflicts": self.conflicts,
            "totals": {"carries": len(self.carries),
                       "renames": sum(1 for c in self.carries if c.how == "rename"),
                       "copies": sum(1 for c in self.carries if c.how == "copy"),
                       "bytes_copied": sum(c.size for c in self.carries if c.how == "copy")},
            "relocations": dict(sorted(self.relocations().items(), key=lambda kv: kv[0].lower())),
        }


# ---------------------------------------------------------------------------
# Planner
# ---------------------------------------------------------------------------

class FilePlanner:
    def __init__(self, source: Listing, image: Listing, *, baseline: Optional[Listing] = None,
                 rules: Optional[FileRules] = None, drive: str = "C:"):
        self.src = source
        self.img = image
        self.base = baseline
        self.rules = rules or FileRules.load()
        self.plan = FilePlan("baseline" if baseline is not None else "image-as-baseline", drive=drive)

    def run(self) -> FilePlan:
        root = self.src.children("") or {}
        img_root = self.img.children("") or {}
        for k, e in sorted(root.items()):
            if e.name.lower() in OS_FILES:
                self.plan.os_files.append(e.name)
                continue
            if k not in img_root:
                continue                                   # not touched by the image: stays where it is
            self.plan.moved_aside.append(e.name)
            self._item(e.name, e)
        p = self.plan
        p.carries.sort(key=lambda c: c.src.lower())
        p.left.sort(key=lambda x: (x["reason"], x["path"].lower()))
        p.set_aside.sort(key=str.lower)
        p.conflicts.sort(key=lambda x: x["src"].lower())
        return p

    # -- helpers -------------------------------------------------------------------
    def _dst(self, s: str, r: FileRule) -> str:
        if r.to is None:
            return s
        rest = s.strip("\\")[len(r.path):]
        return r.to + rest

    def _owned(self, s: str, d: str, r: FileRule) -> bool:
        if self.base is not None and self.base.has(s):
            return True
        if self.img.has(d):
            return True
        return r.to is not None and self.img.has(s)

    def _size(self, s: str, e: Entry) -> int:
        if not e.is_dir:
            return e.size
        total, stack = 0, [s]
        while stack:
            d = stack.pop()
            for c in (self.src.children(d) or {}).values():
                if c.is_dir:
                    stack.append(_join(d, c.name))
                else:
                    total += c.size
        return total

    def _left(self, s: str, reason: str) -> None:
        self.plan.left.append({"path": s, "reason": reason})

    def _top(self, s: str) -> str:
        return s.split("\\", 1)[0]

    # -- walk ----------------------------------------------------------------------
    def _item(self, s: str, e: Entry) -> None:
        r = self.rules.match(s)
        if r is None:
            self._left(s, "no rule (the image's copy stands)")
            return
        if r.kind == "never":
            if e.is_dir and not e.is_link and self.rules.has_nested(s):
                for c in sorted((self.src.children(s) or {}).values(), key=lambda x: x.name.lower()):
                    cs = _join(s, c.name)
                    if self.rules.has_nested(cs) or self.rules.exact(cs) is not None:
                        self._item(cs, c)
                    else:
                        self._left(cs, r.why)
            else:
                self._left(s, r.why)
            return
        d = self._dst(s, r)
        if r.kind == "replace" and self.rules.exact(s) is r:
            replaces = self.img.has(d)
            if replaces:
                self.plan.set_aside.append(d)
            self._carry(s, d, r, e, replaces=replaces)
            return
        if self._owned(s, d, r):
            img = self.img.get(d)
            if e.is_dir and not e.is_link and (img is None or img.is_dir):
                for c in sorted((self.src.children(s) or {}).values(), key=lambda x: x.name.lower()):
                    self._item(_join(s, c.name), c)
            elif img is not None and img.is_dir != e.is_dir:
                self.plan.conflicts.append({"src": s, "dst": d, "reason": "file/folder clash with the image; left in preserved"})
            else:
                top = self._top(s)
                self.plan.windows_owned[top] = self.plan.windows_owned.get(top, 0) + 1
            return
        self._carry(s, d, r, e)

    def _carry(self, s: str, d: str, r: FileRule, e: Entry, replaces: bool = False) -> None:
        short = None
        if r.how == "rename" and hasattr(self.src, "short"):
            short = self.src.short(s)
        self.plan.carries.append(Carry(s, d, r.how, r.why, e.is_dir and not e.is_link,
                                       self._size(s, e) if r.how == "copy" else 0, short, replaces))
