"""Build the new HKLM\\SOFTWARE (DESIGN §6.2, §6.3, §6.5).

Start from the x64 image's SOFTWARE (copy-on-write Overlay) and carry over what
the x86 installation added: third-party keys and values, moved to where a
32-bit installer would have written them on x64 (WOW6432Node, per
x2x/hive/wow64map.py), with paths rewritten (x2x/core/rewrite.py). Windows-owned
data stays the x64 image's, except for a short allowlist of settings
(x2x/data/ownership-rules.json).

"Added by the x86 installation" is decided against a *baseline*:

- baseline mode: a clean x86 SOFTWARE of the same build and edition (fixture
  from the Proxmox golden VM). Keys/values absent from it are new; values that
  differ from it are settings, carried only where the rules say so.
- target-as-baseline mode (no x86 baseline available): a key or value that the
  x64 image already has, at its native or WOW64 location, counts as Windows'.
  Less precise (x86-only Windows keys get carried as harmless leftovers into
  WOW6432Node, and changed Windows settings can't be told apart), and the plan
  says which mode it used.

Rules for a new key P (not in the baseline):
  dst = WOW64 location of P; if dst != P and the x64 image has P natively, P is
  Windows-owned (a cumulative update the baseline predates, or an x86 build of a
  Windows key): skipped. If the image already has dst: merge, adding missing
  values and keys, never overwriting. Otherwise graft the whole subtree.

Every decision is recorded (sorted, deterministic) for the plan.
"""
from __future__ import annotations

import json
import pkgutil
from dataclasses import dataclass
from typing import Iterable, Optional

from x2x.core.rewrite import PathRewriter
from x2x.hive.regf import Value, name_key
from x2x.hive.tree import Graft, MemKey, Overlay
from x2x.hive.wow64map import WOW, map_software

REDIRECTED = ("redirected", "classes-redirected")


# ---------------------------------------------------------------------------
# Rules
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Rule:
    path: str
    kind: str                         # windows | native | setting
    values: Optional[frozenset] = None
    to: tuple = ("native",)
    subtree: bool = False
    secret_values: frozenset = frozenset()
    why: str = ""

    def covers_value(self, name: str) -> bool:
        return self.values is None or name_key(name) in self.values


class Rules:
    def __init__(self, rules: Iterable[Rule]):
        self.by_path: dict[str, Rule] = {}
        for r in rules:
            self.by_path[name_key(r.path)] = r

    @classmethod
    def load(cls, data: Optional[dict] = None) -> "Rules":
        if data is None:
            raw = pkgutil.get_data("x2x", "data/ownership-rules.json")
            if raw is None:
                raise FileNotFoundError("x2x/data/ownership-rules.json")
            data = json.loads(raw.decode("utf-8"))
        out = []
        for r in data["software"]:
            vals = r.get("values")
            out.append(Rule(r["path"], r["rule"], frozenset(name_key(v) for v in vals) if vals is not None else None,
                            tuple(r.get("to", ["native"])), bool(r.get("subtree", False)),
                            frozenset(name_key(v) for v in r.get("secret_values", [])), r.get("why", "")))
        return cls(out)

    def match(self, path: str) -> Optional[Rule]:
        """The rule that governs `path`: windows/native rules cover their subtree; setting rules
        cover their own key (and the subtree when subtree=true). Longest path wins."""
        parts = [p for p in path.split("\\") if p]
        for n in range(len(parts), 0, -1):
            r = self.by_path.get(name_key("\\".join(parts[:n])))
            if r is None:
                continue
            if r.kind in ("windows", "native") or r.subtree or n == len(parts):
                return r
        return None


# ---------------------------------------------------------------------------
# Tree helpers
# ---------------------------------------------------------------------------

def _split(p: str) -> list[str]:
    return [x for x in p.split("\\") if x]


def _join(a: str, b: str) -> str:
    return f"{a}\\{b}" if a else b


def _child_of(node, name: str):
    if hasattr(node, "child"):
        return node.child(name)
    k = name_key(name)
    for c in node.iter_children():
        if name_key(c.name) == k:
            return c
    return None


def _value_of(node, name: str) -> Optional[Value]:
    if node is None:
        return None
    if hasattr(node, "value"):
        return node.value(name)
    k = name_key(name)
    for v in node.iter_values():
        if name_key(v.name) == k:
            return v
    return None


class _Lookup:
    """Cached case-insensitive path lookups in a reader tree (children maps per key)."""

    def __init__(self, root):
        self.root = root
        self._kids: dict[int, dict[str, object]] = {}
        self._cache: dict[str, object] = {"": root}

    def children(self, node) -> dict[str, object]:
        k = id(node)
        if k not in self._kids:
            self._kids[k] = {name_key(c.name): c for c in node.iter_children()}
        return self._kids[k]

    def get(self, path: str):
        key = name_key(path)
        if key in self._cache:
            return self._cache[key]
        parts = _split(path)
        parent = self.get("\\".join(parts[:-1])) if len(parts) > 1 else self.root
        node = self.children(parent).get(name_key(parts[-1])) if parent is not None and parts else None
        self._cache[key] = node
        return node

    def has(self, path: str) -> bool:
        return self.get(path) is not None

    @staticmethod
    def values(node) -> dict[str, Value]:
        return {name_key(v.name): v for v in node.iter_values()} if node is not None else {}


# ---------------------------------------------------------------------------
# The build
# ---------------------------------------------------------------------------

class SoftwareBuild:
    def __init__(self, src_root, target_root, *, baseline_root=None, rewriter: Optional[PathRewriter] = None,
                 rules: Optional[Rules] = None, timestamp: int = 0):
        self.src_root = src_root
        self.target = _Lookup(target_root)
        self.base = _Lookup(baseline_root) if baseline_root is not None else None
        self.rw = rewriter
        self.rules = rules or Rules.load()
        self.ts = timestamp
        self.out = Overlay(target_root)
        self.ops: list[dict] = []
        self.rewrites: list[dict] = []
        self.binary_mentions: list[dict] = []
        self.skipped_windows: dict[str, int] = {}
        self.settings_not_carried: list[dict] = []
        self.unchanged_existing = 0

    # -- public -------------------------------------------------------------------
    def run(self) -> tuple[Overlay, dict]:
        self._walk(self.src_root, "", [], self.base.root if self.base else None)
        report = {
            "mode": "baseline" if self.base else "target-as-baseline",
            "ops": sorted(self.ops, key=lambda o: (o["src"].lower(), o.get("dst", "").lower(), o["op"], o.get("value", ""))),
            "rewrites": sorted(self.rewrites, key=lambda r: (r["dst"].lower(), r["value"].lower())),
            "binary_mentions": sorted(self.binary_mentions, key=lambda r: (r["src"].lower(), r["value"].lower())),
            "skipped_windows_owned": dict(sorted(self.skipped_windows.items())),
            "settings_not_carried": sorted(self.settings_not_carried, key=lambda r: r["src"].lower()),
        }
        if not self.base:
            report["existing_values_not_carried"] = self.unchanged_existing
        return self.out, report

    # -- known / value state -----------------------------------------------------
    def _known(self, path: str, bnode) -> bool:
        if self.base:
            return bnode is not None
        return self.target.has(path) or self.target.has(map_software(path)[0])

    def _value_state(self, path: str, bnode, v: Value) -> str:
        """same | changed | new, relative to the baseline (or to the x64 image). One-off use only."""
        return self._state_in(self._refs(path, bnode), v)

    # -- destinations -------------------------------------------------------------
    @staticmethod
    def _wow64(path: str) -> str:
        return map_software(path)[0]

    def _setting_dests(self, rule: Rule, path: str) -> list[str]:
        out = []
        for t in rule.to:
            d = path if t == "native" else self._wow64(path)
            if name_key(d) not in {name_key(x) for x in out}:
                out.append(d)
        return out

    def _value_dests(self, path: str, rule: Optional[Rule], v: Value, state: str) -> tuple[list[str], str]:
        if rule is not None and rule.kind == "native":
            return [path], "native"
        if rule is not None and rule.kind == "setting" and rule.covers_value(v.name):
            return self._setting_dests(rule, path), "setting"
        if state == "new":
            return [self._wow64(path)], "new"
        return [], "setting_not_allowlisted"

    # -- walking --------------------------------------------------------------------
    def _walk(self, skey, path: str, chain: list, bnode) -> None:
        rule = self.rules.match(path) if path else None
        if rule is not None and rule.kind == "windows":
            self.skipped_windows[rule.path] = self.skipped_windows.get(rule.path, 0) + 1
            return
        if path:
            self._values(skey, path, chain, bnode, rule)
        bkids = self.base.children(bnode) if (self.base and bnode is not None) else {}
        for child in skey.iter_children():
            cpath = _join(path, child.name)
            if not path and name_key(child.name) == name_key(WOW):
                continue                                  # an x86 hive has none; never carry one
            bchild = bkids.get(name_key(child.name)) if self.base else None
            if self._known(cpath, bchild):
                self._walk(child, cpath, chain + [child], bchild)
            else:
                self._new_key(child, cpath, chain + [child])

    def _refs(self, path: str, bnode) -> list[dict[str, Value]]:
        """The value maps a source value is compared with: the baseline key, or the x64 image's key at
        the native path and then at the WOW64 path. Built once per key: keys can hold thousands of
        values (SharedDLLs, Installer\\Folders), so per-value lookups would be quadratic."""
        if self.base:
            return [_Lookup.values(bnode)]
        out, seen = [], set()
        for p in (path, map_software(path)[0]):
            if name_key(p) not in seen:
                seen.add(name_key(p))
                out.append(_Lookup.values(self.target.get(p)))
        return out

    @staticmethod
    def _state_in(refs: list[dict[str, Value]], v: Value) -> str:
        k = name_key(v.name)
        for m in refs:
            tv = m.get(k)
            if tv is not None:
                return "same" if (tv.type, tv.data) == (v.type, v.data) else "changed"
        return "new"

    def _values(self, skey, path: str, chain: list, bnode, rule: Optional[Rule]) -> None:
        changed_names = []
        refs = self._refs(path, bnode)
        out_maps: dict[str, dict[str, Value]] = {}
        for v in skey.iter_values():
            state = self._state_in(refs, v)
            if state == "same":
                continue
            dests, why = self._value_dests(path, rule, v, state)
            if not dests:
                if self.base:
                    changed_names.append(v.name)
                else:
                    self.unchanged_existing += 1
                continue
            secret = rule is not None and name_key(v.name) in rule.secret_values
            for d in dests:
                dk = name_key(d)
                if dk not in out_maps:
                    out_maps[dk] = _Lookup.values(self._out_get(d))
                cur = out_maps[dk].get(name_key(v.name))
                nv = self._rv(path, d, v, record=False, secret=secret)
                if cur is not None and (cur.type, cur.data) == (nv.type, nv.data):
                    continue
                if cur is not None and why not in ("setting", "native"):
                    self.ops.append({"op": "keep_target_value", "src": path, "dst": d, "value": v.name, "reason": why})
                    continue
                self._rv(path, d, v, record=True, secret=secret)
                self._ensure(d, chain).set_value(nv.name, nv.type, nv.data)
                out_maps[dk][name_key(nv.name)] = nv
                self.ops.append({"op": "set_value", "src": path, "dst": d, "value": v.name, "reason": why})
        if changed_names:
            self.settings_not_carried.append({"src": path, "values": sorted(changed_names, key=str.lower)})

    def _new_key(self, skey, path: str, chain: list) -> None:
        rule = self.rules.match(path)
        if rule is not None and rule.kind == "windows":
            self.skipped_windows[rule.path] = self.skipped_windows.get(rule.path, 0) + 1
            return
        if rule is not None and rule.kind == "native":
            dests, why = [path], "native"
        elif rule is not None and rule.kind == "setting":
            dests, why = self._setting_dests(rule, path), "setting"
        else:
            dst, disp = map_software(path)
            if disp in REDIRECTED and self.target.has(path):
                self.ops.append({"op": "skip", "src": path, "dst": dst, "reason": "windows_owned_in_target"})
                return
            dests, why = [dst], "new"
        for d in dests:
            if self._out_has(d):
                self._merge(skey, path, d, chain, why)
            else:
                self._graft(skey, path, d, chain, why)

    # -- output tree --------------------------------------------------------------
    def _out_get(self, path: str):
        node = self.out
        for part in _split(path):
            node = _child_of(node, part)
            if node is None:
                return None
        return node

    def _out_has(self, path: str) -> bool:
        return self._out_get(path) is not None

    def _ensure(self, dst: str, chain: list):
        """Writable node at dst, creating missing keys with the SD/timestamp of the matching source key."""
        parts = _split(dst)
        node = self.out
        for i, part in enumerate(parts):
            c = node.child(part)
            if c is None:
                src = self._aligned_src(parts, i, chain)
                c = node.put(MemKey(part, sd=src.sd if src is not None else node.sd,
                                    timestamp=src.timestamp if src is not None else self.ts,
                                    class_raw=None))
            elif not isinstance(c, (Overlay, MemKey)):
                c = node.put(Overlay(c))
            node = c
        return node

    @staticmethod
    def _aligned_src(parts: list[str], i: int, chain: list):
        """Source key that corresponds to parts[i] (paths share their tail after any WOW6432Node)."""
        off = len(parts) - 1 - i
        j = len(chain) - 1 - off
        if 0 <= j < len(chain) and name_key(chain[j].name) == name_key(parts[i]):
            return chain[j]
        return None

    def _graft(self, skey, path: str, dst: str, chain: list, why: str) -> None:
        parts = _split(dst)
        parent = self._ensure("\\".join(parts[:-1]), chain[:-1])
        keys, vals = self._record_subtree(skey, path, dst)

        def fn(rel: str, v: Value, _p=path, _d=dst) -> Value:
            return self._rv(_join(_p, rel), _join(_d, rel), v, record=False)

        def skip(rel: str, _p=path) -> bool:
            r = self.rules.match(_join(_p, rel))
            return r is not None and r.kind == "windows"

        parent.put(Graft(skey, fn if self.rw else None, name=parts[-1], skip=skip))
        self.ops.append({"op": "graft", "src": path, "dst": dst, "keys": keys, "values": vals, "reason": why})

    def _record_subtree(self, skey, path: str, dst: str) -> tuple[int, int]:
        keys = vals = 0
        stack = [(skey, path, dst)]
        while stack:
            k, p, d = stack.pop()
            r = self.rules.match(p)
            if r is not None and r.kind == "windows":
                self.skipped_windows[r.path] = self.skipped_windows.get(r.path, 0) + 1
                continue
            keys += 1
            for v in k.iter_values():
                vals += 1
                self._rv(p, d, v, record=True)
            for c in k.iter_children():
                stack.append((c, _join(p, c.name), _join(d, c.name)))
        return keys, vals

    def _merge(self, skey, path: str, dst: str, chain: list, why: str) -> None:
        node = self._ensure(dst, chain)
        added, kept = [], []
        for v in skey.iter_values():
            cur = node.value(v.name)
            nv = self._rv(path, dst, v, record=cur is None)
            if cur is None:
                node.set_value(nv.name, nv.type, nv.data)
                added.append(v.name)
            elif (cur.type, cur.data) != (nv.type, nv.data):
                kept.append(v.name)
        if added or kept:
            self.ops.append({"op": "merge", "src": path, "dst": dst, "added_values": sorted(added, key=str.lower),
                             "kept_target_values": sorted(kept, key=str.lower), "reason": why})
        for c in skey.iter_children():
            cpath, cdst = _join(path, c.name), _join(dst, c.name)
            r = self.rules.match(cpath)
            if r is not None and r.kind == "windows":
                self.skipped_windows[r.path] = self.skipped_windows.get(r.path, 0) + 1
                continue
            if self._out_has(cdst):
                self._merge(c, cpath, cdst, chain + [c], why)
            else:
                self._graft(c, cpath, cdst, chain + [c], why)

    # -- values ---------------------------------------------------------------------
    def _rv(self, src_path: str, dst_path: str, v: Value, *, record: bool, secret: bool = False) -> Value:
        if self.rw is None or secret:
            return v
        new, r = self.rw.rewrite_value(v.type, v.data)
        if record:
            if r.changes:
                self.rewrites.append({"src": src_path, "dst": dst_path, "value": v.name,
                                      "changes": [c.as_dict() for c in r.changes]})
            if r.skipped:
                self.binary_mentions.append({"src": src_path, "value": v.name, "notes": list(r.skipped)})
        return Value(v.name, v.type, new) if new is not None else v
