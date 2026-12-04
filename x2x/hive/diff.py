"""Structural diff of two registry trees (oracle checks in TR-002, verify in M4).

Works on any Node (reader Key, MemKey, Overlay, Graft). Names compare
case-insensitively, like Windows. Output order is deterministic (sorted by the
case-folded path, then value name), so results diff cleanly between runs.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Iterator, Optional

from x2x.hive.regf import REG_EXPAND_SZ, REG_MULTI_SZ, REG_SZ, TYPE_NAMES, Value, name_key


@dataclass(frozen=True)
class Change:
    op: str                               # key_added | key_removed | value_added | value_removed | value_changed
    path: str                             # key path relative to the roots ('' = root); case as in the newer tree
    value: Optional[str] = None           # value name for value_* ops ('' = default value)
    before: Optional[Value] = None
    after: Optional[Value] = None

    def as_dict(self) -> dict:
        d: dict = {"op": self.op, "key": self.path}
        if self.value is not None:
            d["value"] = self.value
        if self.before is not None:
            d["before"] = show(self.before)
        if self.after is not None:
            d["after"] = show(self.after)
        return d


def show(v: Value, limit: int = 512) -> str:
    """Readable rendering of a value's data for reports."""
    t = TYPE_NAMES.get(v.type, str(v.type))
    if v.type in (REG_SZ, REG_EXPAND_SZ, REG_MULTI_SZ):
        n = len(v.data) - (len(v.data) % 2)
        s = v.data[:n].decode("utf-16-le", "replace").rstrip("\0")
        if v.type == REG_MULTI_SZ:
            s = " | ".join(s.split("\0"))
        return f"{t}:{s[:limit]}"
    h = v.data[: limit // 2].hex()
    return f"{t}:{h}{'...' if len(v.data) > limit // 2 else ''}"


def _kids(node) -> dict:
    return {name_key(c.name): c for c in node.iter_children()}


def _vals(node) -> dict:
    return {name_key(v.name): v for v in node.iter_values()}


def _join(a: str, b: str) -> str:
    return f"{a}\\{b}" if a else b


def diff_trees(a, b, *, skip: Optional[Callable[[str], bool]] = None, expand: bool = True) -> Iterator[Change]:
    """Changes that turn tree `a` into tree `b`, in pre-order (a key's values, then its subkeys, sorted).

    expand=True also lists every value and key inside an added or removed
    subtree, so the result can be compared value by value. skip(path) prunes a
    subtree (path relative to the roots).
    """
    yield from _walk(a, b, "", skip, expand)


def _walk(ka, kb, path: str, skip, expand: bool) -> Iterator[Change]:
    if ka is None or kb is None:
        node, added = (kb, True) if ka is None else (ka, False)
        for v in sorted(node.iter_values(), key=lambda x: name_key(x.name)):
            yield Change("value_added" if added else "value_removed", path, v.name,
                         None if added else v, v if added else None)
        ca, cb = ({}, _kids(node)) if added else (_kids(node), {})
    else:
        va, vb = _vals(ka), _vals(kb)
        for k in sorted(set(va) | set(vb)):
            x, y = va.get(k), vb.get(k)
            if x is None:
                yield Change("value_added", path, y.name, None, y)
            elif y is None:
                yield Change("value_removed", path, x.name, x, None)
            elif (x.type, x.data) != (y.type, y.data):
                yield Change("value_changed", path, y.name, x, y)
        ca, cb = _kids(ka), _kids(kb)
    for k in sorted(set(ca) | set(cb)):
        x, y = ca.get(k), cb.get(k)
        p = _join(path, (y or x).name)
        if skip is not None and skip(p):
            continue
        if x is None or y is None:
            yield Change("key_added" if x is None else "key_removed", p)
            if not expand:
                continue
        yield from _walk(x, y, p, skip, expand)
