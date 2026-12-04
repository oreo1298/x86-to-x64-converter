"""Per-user hives (DESIGN §6.3): NTUSER.DAT and UsrClass.dat.

The user's own hive is kept (the original is renamed, never modified) and a
rewritten copy is written:

- NTUSER.DAT: HKCU\\Software is shared between the 32- and 64-bit views on x64, so
  the layout stays; every string value is passed through the path rewriter (user
  settings that point into relocated folders, Run entries, MRU lists stored as
  strings, Environment). For a few Windows keys whose *value names* are paths
  (compatibility layers, MUI cache), the names are rewritten too.
- UsrClass.dat (HKCU\\Software\\Classes): the per-user COM registrations of a 32-bit
  Windows are 32-bit, so the redirected Classes subkeys (CLSID, Interface,
  DirectShow, Media Type, MediaFoundation) move under WOW6432Node, as a 32-bit
  installer would have written them on x64. Everything else stays, rewritten.

Binary values are never edited; mentions of relocated paths are reported.
"""
from __future__ import annotations

from typing import Optional

from x2x.core.rewrite import PathRewriter
from x2x.hive.regf import Value, name_key
from x2x.hive.tree import Graft, MemKey, Overlay
from x2x.hive.wow64map import REDIRECTED_CLASSES, WOW

# Keys (hive-relative) whose value *names* are paths.
NAME_PATH_KEYS = {
    "ntuser": (
        "Software\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Layers",
        "Software\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Compatibility Assistant\\Store",
        "Software\\Microsoft\\Windows\\ShellNoRoam\\MUICache",
    ),
    "usrclass": (
        "Local Settings\\Software\\Microsoft\\Windows\\Shell\\MuiCache",
    ),
}


class UserHiveBuild:
    def __init__(self, root, kind: str, rewriter: Optional[PathRewriter], *, timestamp: int = 0):
        if kind not in NAME_PATH_KEYS:
            raise ValueError(f"kind must be one of {sorted(NAME_PATH_KEYS)}")
        self.root = root
        self.kind = kind
        self.rw = rewriter
        self.ts = timestamp
        self._name_keys = {name_key(p) for p in NAME_PATH_KEYS[kind]}
        self.rewrites: list[dict] = []
        self.renamed_values: list[dict] = []
        self.binary_mentions: list[dict] = []
        self.moved: list[dict] = []
        self.conflicts: list[dict] = []

    # -- values ------------------------------------------------------------------
    def _fn(self, record: bool):
        def fn(path: str, v: Value) -> Optional[Value]:
            return self._value(path, v, record)
        return fn

    def _value(self, path: str, v: Value, record: bool) -> Value:
        if self.rw is None:
            return v
        name = v.name
        if name and name_key(path) in self._name_keys:
            r = self.rw.rewrite(name)
            if r.changes:
                name = r.text
                if record:
                    self.renamed_values.append({"key": path, "before": v.name, "after": name})
        new, r = self.rw.rewrite_value(v.type, v.data)
        if record:
            if r.changes:
                self.rewrites.append({"key": path, "value": name, "changes": [c.as_dict() for c in r.changes]})
            if r.skipped:
                self.binary_mentions.append({"key": path, "value": name, "notes": list(r.skipped)})
        return Value(name, v.type, new if new is not None else v.data)

    def _record(self, node, path: str) -> None:
        """Walk once at plan time so every rewrite is in the record (the Graft repeats it at write time)."""
        stack = [(node, path)]
        while stack:
            k, p = stack.pop()
            seen: dict[str, str] = {}
            for v in k.iter_values():
                nv = self._value(p, v, True)
                kk = name_key(nv.name)
                if kk in seen:
                    self.conflicts.append({"key": p, "value": nv.name, "from": [seen[kk], v.name]})
                seen[kk] = v.name
            for c in k.iter_children():
                stack.append((c, f"{p}\\{c.name}" if p else c.name))

    # -- build -------------------------------------------------------------------
    def run(self):
        fn = self._fn(record=False)
        self._record(self.root, "")
        out = Overlay(Graft(self.root, fn if self.rw else None, name=self.root.name))
        if self.kind == "usrclass":
            self._move_redirected(out)
        report = {
            "kind": self.kind,
            "rewrites": sorted(self.rewrites, key=lambda r: (r["key"].lower(), r["value"].lower())),
            "renamed_values": sorted(self.renamed_values, key=lambda r: (r["key"].lower(), r["before"].lower())),
            "binary_mentions": sorted(self.binary_mentions, key=lambda r: (r["key"].lower(), r["value"].lower())),
            "moved_to_wow6432node": sorted(self.moved, key=lambda r: r["src"].lower()),
            "value_name_conflicts": self.conflicts,
        }
        return out, report

    def _move_redirected(self, out: Overlay) -> None:
        wow = out.child(WOW)
        for name in REDIRECTED_CLASSES:
            src = out.child(name)
            if src is None:
                continue
            if wow is None:
                wow = out.put(MemKey(WOW, sd=out.sd, timestamp=self.ts))
            elif not isinstance(wow, (Overlay, MemKey)):
                wow = out.put(Overlay(wow))
            existing = wow.child(name)
            if existing is not None:
                # an x86 UsrClass has no WOW6432Node; if one exists, never overwrite it
                self.conflicts.append({"key": f"{WOW}\\{name}", "reason": "already exists; per-user classes left in place"})
                continue
            moved = Overlay(src.base if isinstance(src, Overlay) else src, name=name)
            wow.put(moved)
            out.delete(name)
            self.moved.append({"src": name, "dst": f"{WOW}\\{name}", "keys": _count(src)})


def _count(node) -> int:
    n, stack = 0, [node]
    while stack:
        k = stack.pop()
        n += 1
        stack.extend(k.iter_children())
    return n
