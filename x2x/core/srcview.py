"""Read-only, case-insensitive view of a Windows volume mounted at a directory.

`SourceView(root)` resolves Windows-style relative paths ("Windows\\System32\\config")
case-insensitively against whatever is mounted at `root`: an ntfs-3g mount on
Linux, a drive letter in WinPE, or a plain directory tree in tests.

Short (8.3) names come from the platform when it has them:
- Linux ntfs-3g: the `system.ntfs_dos_name` xattr;
- Windows: GetShortPathNameW;
- tests: a `shortnames` dict {relpath_lower: SHORT}.
"""
from __future__ import annotations

import os
import sys
from functools import lru_cache
from typing import Iterator, Optional


class SourceView:
    def __init__(self, root: str, shortnames: Optional[dict[str, str]] = None,
                 aliases: Optional[dict[str, str]] = None):
        """aliases: {Windows-relative prefix: real directory}. Used by the live backend when a
        32-bit Python runs on 64-bit Windows: "Windows\\System32" must resolve to the virtual
        "Windows\\Sysnative" (not listed by the parent directory), or WOW64 file system
        redirection would show SysWOW64 instead."""
        self.root = os.path.abspath(root)
        self._short = {k.lower(): v for k, v in (shortnames or {}).items()}
        self._aliases = sorted(((self.norm(k).lower().split("\\"), v) for k, v in (aliases or {}).items()),
                               key=lambda a: -len(a[0]))

    # -- path resolution --
    @staticmethod
    def norm(rel: str) -> str:
        rel = rel.replace("/", "\\").strip("\\")
        if len(rel) >= 2 and rel[1] == ":":
            rel = rel[2:].lstrip("\\")
        return rel

    @lru_cache(maxsize=65536)
    def _listing(self, real_dir: str) -> dict[str, str]:
        try:
            return {n.lower(): n for n in os.listdir(real_dir)}
        except OSError:
            return {}

    def real(self, rel: str) -> Optional[str]:
        """Real filesystem path for a Windows relative path, or None if it doesn't exist."""
        cur = self.root
        parts = [p for p in self.norm(rel).split("\\") if p]
        low = [p.lower() for p in parts]
        for pre, real_dir in self._aliases:
            if low[:len(pre)] == pre:
                if not os.path.isdir(real_dir):
                    return None
                cur, parts = real_dir, parts[len(pre):]
                break
        for part in parts:
            hit = self._listing(cur).get(part.lower())
            if hit is None:
                # maybe it's an 8.3 alias
                hit = self._from_short(cur, part)
                if hit is None:
                    return None
            cur = os.path.join(cur, hit)
        return cur

    def exists(self, rel: str) -> bool:
        return self.real(rel) is not None

    def isdir(self, rel: str) -> bool:
        r = self.real(rel)
        return r is not None and os.path.isdir(r) and not os.path.islink(r)

    def isfile(self, rel: str) -> bool:
        r = self.real(rel)
        return r is not None and os.path.isfile(r)

    def listdir(self, rel: str) -> list[str]:
        r = self.real(rel)
        if r is None or not os.path.isdir(r):
            return []
        return sorted(self._listing(r).values(), key=str.lower)

    def read(self, rel: str, n: int = -1) -> bytes:
        r = self.real(rel)
        if r is None:
            raise FileNotFoundError(rel)
        with open(r, "rb") as f:
            return f.read() if n < 0 else f.read(n)

    def size(self, rel: str) -> int:
        r = self.real(rel)
        if r is None:
            raise FileNotFoundError(rel)
        return os.path.getsize(r)

    def walk(self, rel: str, *, max_depth: int = 32) -> Iterator[tuple[str, list[str], list[str]]]:
        """Like os.walk with Windows-relative paths; never follows symlinks/junctions."""
        base = self.real(rel)
        if base is None:
            return
        start = self.norm(rel)
        for dirpath, dirs, files in os.walk(base, followlinks=False):
            relp = os.path.relpath(dirpath, base)
            relw = start if relp == "." else (start + "\\" if start else "") + relp.replace(os.sep, "\\")
            depth = 0 if relp == "." else relp.count(os.sep) + 1
            dirs[:] = sorted([d for d in dirs if not os.path.islink(os.path.join(dirpath, d))], key=str.lower)
            if depth >= max_depth:
                dirs[:] = []
            yield relw, dirs, sorted(files, key=str.lower)

    # -- short names --
    def short_name(self, rel: str) -> Optional[str]:
        """The 8.3 name of the last component, if the filesystem has one."""
        rel = self.norm(rel)
        if rel.lower() in self._short:
            return self._short[rel.lower()]
        r = self.real(rel)
        if r is None:
            return None
        if sys.platform.startswith("linux"):
            try:
                v = os.getxattr(r, "system.ntfs_dos_name")
                return v.decode("ascii", "replace").rstrip("\0") or None
            except OSError:
                return None
        if sys.platform == "win32":  # UNTESTED-ON-WINDOWS
            import ctypes
            buf = ctypes.create_unicode_buffer(1024)
            n = ctypes.windll.kernel32.GetShortPathNameW("\\\\?\\" + r, buf, 1024)
            if n:
                short = buf.value.rsplit("\\", 1)[-1]
                return short if short.lower() != os.path.basename(r).lower() else None
        return None

    def _from_short(self, real_dir: str, part: str) -> Optional[str]:
        if "~" not in part:
            return None
        for name in self._listing(real_dir).values():
            relp = os.path.relpath(os.path.join(real_dir, name), self.root).replace(os.sep, "\\")
            sn = self.short_name(relp)
            if sn and sn.lower() == part.lower():
                return name
        return None

    def free_bytes(self) -> Optional[int]:
        try:
            import shutil
            return shutil.disk_usage(self.root).free
        except OSError:
            return None
