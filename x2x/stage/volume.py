"""Volumes the executor works on: paths are volume-relative, backslash-separated, '' = root.

Every write is create-only: nothing here overwrites an existing file or replaces an
existing directory. Removal exists only for what the executor itself created
(undo of `delete_created`, `remove_applied`) and for Windows' own pagefile/hiberfil/
swapfile; the executor decides when it's allowed, and the volume refuses the root
and anything under `$X2X\\preserved` regardless.

  LocalVolume    a mounted volume or plain directory (WinPE drive, ntfs-3g mount, tests)
  VirtualVolume  in memory, over a listing; used by the dry run to replay a whole plan
                 (D-013: every precondition is checked before anything touches a disk)

Backends add 8.3 short names: x2x/backends/linux/ntfs3g.py (xattr) and
x2x/backends/windows/volume.py (SetFileShortNameW).
"""
from __future__ import annotations

import hashlib
import os
import shutil
import stat
import sys
from typing import Iterable, Optional

from x2x.hive.regf import name_key

PROTECTED = ("$X2X\\preserved",)


class VolumeError(Exception):
    pass


def norm(rel: str) -> str:
    return rel.replace("/", "\\").strip("\\")


def split(rel: str) -> tuple[str, str]:
    parent, _, leaf = norm(rel).rpartition("\\")
    return parent, leaf


def guard_removal(rel: str) -> None:
    r = norm(rel)
    if not r:
        raise VolumeError("refusing to remove the volume root")
    k = name_key(r)
    for p in PROTECTED:
        pk = name_key(p)
        if k == pk or k.startswith(pk + "\\"):
            raise VolumeError(f"refusing to remove {rel}: under {p} (the original installation)")


class Volume:
    """Interface. `digest` is a SHA-256 of a file's bytes, or of a directory tree
    (sorted relative names, kinds and file digests): equal digests = identical copies."""
    name = "volume"
    supports_short_names = False

    def exists(self, rel: str) -> bool: raise NotImplementedError
    def is_dir(self, rel: str) -> bool: raise NotImplementedError
    def listdir(self, rel: str) -> list[str]: raise NotImplementedError
    def mkdir(self, rel: str) -> None: raise NotImplementedError
    def rmdir(self, rel: str) -> None: raise NotImplementedError
    def rename(self, src: str, dst: str) -> None: raise NotImplementedError
    def copy(self, src: str, dst: str, *, src_vol: Optional["Volume"] = None) -> None: raise NotImplementedError
    def write_bytes(self, rel: str, data: bytes) -> None: raise NotImplementedError
    def read_bytes(self, rel: str) -> bytes: raise NotImplementedError
    def digest(self, rel: str) -> str: raise NotImplementedError
    def remove(self, rel: str) -> None: raise NotImplementedError
    def free_bytes(self) -> Optional[int]: return None

    def get_short_name(self, rel: str) -> Optional[str]:
        return None

    def set_short_name(self, rel: str, short: str) -> None:
        raise VolumeError(f"{self.name}: no 8.3 name support")

    # helpers built on the primitives
    def makedirs(self, rel: str) -> list[str]:
        """Create missing parents and `rel`; returns what was created, outermost first."""
        made: list[str] = []
        cur = ""
        for part in [p for p in norm(rel).split("\\") if p]:
            cur = f"{cur}\\{part}" if cur else part
            if not self.exists(cur):
                self.mkdir(cur)
                made.append(cur)
            elif not self.is_dir(cur):
                raise VolumeError(f"{cur} exists and isn't a directory")
        return made


# ---------------------------------------------------------------------------
# A real directory tree
# ---------------------------------------------------------------------------

def _file_digest(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


class LocalVolume(Volume):
    def __init__(self, root: str, *, name: Optional[str] = None):
        self.root = os.path.abspath(root)
        self.name = name or self.root

    # Windows names are case-insensitive; a Linux mount isn't. Resolve each existing
    # component case-insensitively so plan paths match the volume's real names.
    def path(self, rel: str) -> str:
        cur = self.root
        for part in [p for p in norm(rel).split("\\") if p]:
            nxt = os.path.join(cur, part)
            if not os.path.lexists(nxt) and os.path.isdir(cur):
                k = name_key(part)
                for n in os.listdir(cur):
                    if name_key(n) == k:
                        nxt = os.path.join(cur, n)
                        break
            cur = nxt
        return cur

    def exists(self, rel: str) -> bool:
        return os.path.lexists(self.path(rel))

    def is_dir(self, rel: str) -> bool:
        p = self.path(rel)
        return os.path.isdir(p) and not os.path.islink(p)

    def listdir(self, rel: str) -> list[str]:
        return sorted(os.listdir(self.path(rel)), key=name_key)

    def _new(self, rel: str) -> str:
        parent, leaf = split(rel)
        pp = self.path(parent)
        if not os.path.isdir(pp):
            raise VolumeError(f"{self.name}: parent of {rel} doesn't exist")
        dst = os.path.join(pp, leaf)
        if self.exists(rel):
            raise VolumeError(f"{self.name}: {rel} already exists (never overwritten)")
        return dst

    def mkdir(self, rel: str) -> None:
        os.mkdir(self._new(rel))

    def rmdir(self, rel: str) -> None:               # empty directories only, so only the root is off-limits
        if not norm(rel):
            raise VolumeError("refusing to remove the volume root")
        os.rmdir(self.path(rel))

    def rename(self, src: str, dst: str) -> None:
        s = self.path(src)
        if not os.path.lexists(s):
            raise VolumeError(f"{self.name}: rename source {src} doesn't exist")
        d = self._new(dst)
        os.rename(s, d)                  # same volume: a move of the MFT entry, nothing copied

    def copy(self, src: str, dst: str, *, src_vol: Optional[Volume] = None) -> None:
        sv = src_vol if src_vol is not None else self
        if not isinstance(sv, LocalVolume):
            raise VolumeError("copy between different volume kinds")
        s = sv.path(src)
        if not os.path.lexists(s):
            raise VolumeError(f"{sv.name}: copy source {src} doesn't exist")
        d = self._new(dst)
        # UNTESTED-ON-WINDOWS: attributes/ADS via shutil on WinPE; ACLs are the destination's inherited ones (D-015)
        if os.path.isdir(s) and not os.path.islink(s):
            shutil.copytree(s, d, symlinks=True)
        else:
            shutil.copy2(s, d, follow_symlinks=False)

    def write_bytes(self, rel: str, data: bytes) -> None:
        d = self._new(rel)
        with open(d, "xb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())

    def read_bytes(self, rel: str) -> bytes:
        with open(self.path(rel), "rb") as f:
            return f.read()

    def digest(self, rel: str) -> str:
        p = self.path(rel)
        if os.path.islink(p):
            return hashlib.sha256(b"link:" + os.readlink(p).encode("utf-8", "surrogateescape")).hexdigest()
        if not os.path.isdir(p):
            return _file_digest(p)
        h = hashlib.sha256()
        for base, dirs, files in os.walk(p):
            dirs.sort(key=name_key)
            relb = os.path.relpath(base, p)
            for n in sorted(files, key=name_key):
                fp = os.path.join(base, n)
                kind = "L" if os.path.islink(fp) else "F"
                d = (hashlib.sha256(os.readlink(fp).encode("utf-8", "surrogateescape")).hexdigest()
                     if kind == "L" else _file_digest(fp))
                h.update(f"{kind}\0{name_key(os.path.join(relb, n))}\0{d}\n".encode())
            for n in dirs:
                fp = os.path.join(base, n)
                if os.path.islink(fp):
                    h.update(f"L\0{name_key(os.path.join(relb, n))}\0{os.readlink(fp)}\n".encode())
                else:
                    h.update(f"D\0{name_key(os.path.join(relb, n))}\n".encode())
        return h.hexdigest()

    def remove(self, rel: str) -> None:
        guard_removal(rel)
        p = self.path(rel)
        if _is_link(p):                   # symlink or junction: remove the link, never what it points to
            try:
                os.unlink(p)
            except (IsADirectoryError, PermissionError):
                os.rmdir(p)               # UNTESTED-ON-WINDOWS: directory junction
        elif os.path.isdir(p):
            shutil.rmtree(p, onexc=_force_writable) if _RMTREE_ONEXC else shutil.rmtree(p, onerror=_force_writable)
        else:
            try:
                os.remove(p)
            except PermissionError:
                _force_writable(os.remove, p, None)

    def free_bytes(self) -> Optional[int]:
        return shutil.disk_usage(self.root).free


_RMTREE_ONEXC = sys.version_info >= (3, 12)


def _is_link(p: str) -> bool:
    return os.path.islink(p) or bool(getattr(os.path, "isjunction", lambda _: False)(p))


def _force_writable(func, path, _exc) -> None:
    """Read-only files (bootmgr, files copied with their attributes) can't be deleted on Windows until writable."""
    os.chmod(path, stat.S_IWRITE | stat.S_IREAD)
    func(path)


# ---------------------------------------------------------------------------
# In memory, over listings (dry run)
# ---------------------------------------------------------------------------

class _VNode:
    __slots__ = ("name", "is_dir", "size", "token", "short", "_kids", "_origin")

    def __init__(self, name: str, is_dir: bool, size: int = 0, token: str = "", short: Optional[str] = None,
                 origin: Optional[tuple] = None):
        self.name, self.is_dir, self.size, self.token, self.short = name, is_dir, size, token, short
        self._kids: Optional[dict[str, "_VNode"]] = None if origin else ({} if is_dir else None)
        self._origin = origin                      # (listing, path) for lazy children

    def kids(self) -> dict[str, "_VNode"]:
        if self._kids is None:
            self._kids = {}
            if self._origin is not None:
                listing, path = self._origin
                for k, e in (listing.children(path) or {}).items():
                    p = f"{path}\\{e.name}" if path else e.name
                    self._kids[name_key(e.name)] = _VNode(
                        e.name, e.is_dir and not e.is_link, e.size, f"{id(listing)}:{name_key(p)}", e.short,
                        (listing, p) if e.is_dir and not e.is_link else None)
        return self._kids

    def clone(self, name: str) -> "_VNode":
        n = _VNode(name, self.is_dir, self.size, self.token, None)
        if self.is_dir:
            n._kids = {k: c.clone(c.name) for k, c in self.kids().items()}
        return n


class VirtualVolume(Volume):
    """A volume simulated in memory: starts as `listing` (or empty), records every change.
    File contents are tokens, so copies compare equal and writes compare by their bytes."""
    supports_short_names = True

    def __init__(self, listing=None, *, name: str = "virtual", free: Optional[int] = None):
        self.name = name
        self.root = _VNode("", True, origin=(listing, "") if listing is not None else None)
        self.log: list[tuple] = []
        self._free = free

    def _find(self, rel: str) -> Optional[_VNode]:
        n = self.root
        for part in [p for p in norm(rel).split("\\") if p]:
            if not n.is_dir:
                return None
            n = n.kids().get(name_key(part))
            if n is None:
                return None
        return n

    def _need(self, rel: str) -> _VNode:
        n = self._find(rel)
        if n is None:
            raise VolumeError(f"{self.name}: {rel} doesn't exist")
        return n

    def _parent_for_new(self, rel: str) -> tuple[_VNode, str]:
        parent, leaf = split(rel)
        p = self._find(parent)
        if p is None or not p.is_dir:
            raise VolumeError(f"{self.name}: parent of {rel} doesn't exist")
        if name_key(leaf) in p.kids():
            raise VolumeError(f"{self.name}: {rel} already exists (never overwritten)")
        return p, leaf

    def exists(self, rel: str) -> bool:
        return self._find(rel) is not None

    def is_dir(self, rel: str) -> bool:
        n = self._find(rel)
        return n is not None and n.is_dir

    def listdir(self, rel: str) -> list[str]:
        return sorted((c.name for c in self._need(rel).kids().values()), key=name_key)

    def mkdir(self, rel: str) -> None:
        p, leaf = self._parent_for_new(rel)
        p.kids()[name_key(leaf)] = _VNode(leaf, True)
        self.log.append(("mkdir", norm(rel)))

    def rmdir(self, rel: str) -> None:               # empty directories only, so only the root is off-limits
        if not norm(rel):
            raise VolumeError("refusing to remove the volume root")
        n = self._need(rel)
        if not n.is_dir or n.kids():
            raise VolumeError(f"{self.name}: {rel} isn't an empty directory")
        parent, leaf = split(rel)
        del self._need(parent).kids()[name_key(leaf)]
        self.log.append(("rmdir", norm(rel)))

    def rename(self, src: str, dst: str) -> None:
        n = self._need(src)
        p, leaf = self._parent_for_new(dst)
        sp, sleaf = split(src)
        del self._need(sp).kids()[name_key(sleaf)]
        n.name, n.short = leaf, None               # like ntfs-3g: a rename drops the DOS name (D-005)
        p.kids()[name_key(leaf)] = n
        self.log.append(("rename", norm(src), norm(dst)))

    def copy(self, src: str, dst: str, *, src_vol: Optional[Volume] = None) -> None:
        sv = src_vol if src_vol is not None else self
        if not isinstance(sv, VirtualVolume):
            raise VolumeError("copy between different volume kinds")
        n = sv._need(src)
        p, leaf = self._parent_for_new(dst)
        p.kids()[name_key(leaf)] = n.clone(leaf)
        self.log.append(("copy", sv.name, norm(src), norm(dst)))

    def write_bytes(self, rel: str, data: bytes) -> None:
        p, leaf = self._parent_for_new(rel)
        p.kids()[name_key(leaf)] = _VNode(leaf, False, len(data), "sha256:" + hashlib.sha256(data).hexdigest())
        self.log.append(("write", norm(rel), len(data)))

    def read_bytes(self, rel: str) -> bytes:
        raise VolumeError(f"{self.name}: contents aren't available in a dry run")

    def digest(self, rel: str) -> str:
        n = self._need(rel)
        if not n.is_dir:
            return n.token[7:] if n.token.startswith("sha256:") else hashlib.sha256(n.token.encode()).hexdigest()
        h = hashlib.sha256()
        stack = [("", n)]
        while stack:
            path, d = stack.pop()
            for k in sorted(d.kids()):
                c = d.kids()[k]
                cp = f"{path}\\{k}" if path else k
                if c.is_dir:
                    h.update(f"D\0{cp}\n".encode())
                    stack.append((cp, c))
                else:
                    h.update(f"F\0{cp}\0{c.token}\n".encode())
        return h.hexdigest()

    def remove(self, rel: str) -> None:
        guard_removal(rel)
        self._need(rel)
        parent, leaf = split(rel)
        del self._need(parent).kids()[name_key(leaf)]
        self.log.append(("remove", norm(rel)))

    def attach(self, listing, *, skip: Iterable[str] = ()) -> list[str]:
        """Lay `listing`'s root entries into the volume root (image apply); returns their names."""
        names: list[str] = []
        skipk = {name_key(s) for s in skip}
        for k, e in sorted((listing.children("") or {}).items()):
            if k in skipk:
                continue
            if k in self.root.kids():
                raise VolumeError(f"{self.name}: image entry {e.name} already exists at the root")
            self.root.kids()[k] = _VNode(e.name, e.is_dir and not e.is_link, e.size, f"{id(listing)}:{k}", e.short,
                                         (listing, e.name) if e.is_dir and not e.is_link else None)
            names.append(e.name)
        self.log.append(("attach", len(names)))
        return names

    def get_short_name(self, rel: str) -> Optional[str]:
        return self._need(rel).short

    def set_short_name(self, rel: str, short: str) -> None:
        n = self._need(rel)
        parent, _ = split(rel)
        for c in self._need(parent).kids().values():
            if c is not n and c.short and name_key(c.short) == name_key(short):
                raise VolumeError(f"{self.name}: short name {short} is taken in {parent or 'the root'}")
        n.short = short
        self.log.append(("short", norm(rel), short))

    def free_bytes(self) -> Optional[int]:
        return self._free
