"""Editable views over hives, all satisfying regf.Node so write_hive() can serialize them.

- MemKey: a key that lives entirely in memory (new keys, test fixtures).
- Overlay: a copy-on-write view over any Node (typically a reader Key from the
  clean x64 hive). Only touched keys get materialized; untouched subtrees are
  streamed from the source file at write time, so memory stays small.
- Graft: a read-only view of a source subtree with a value transform applied
  on the fly (path rewriting) and optional renames. Used to transplant
  third-party subtrees from the x86 hive into the x64 tree.
"""
from __future__ import annotations

from typing import Callable, Iterable, Iterator, Optional

from x2x.hive.regf import Node, Value, name_key

DELETED = object()


class MemKey:
    def __init__(self, name: str, *, class_raw: Optional[bytes] = None, sd: bytes = b"", timestamp: int = 0,
                 flags: int = 0, user_flags: int = 0):
        self.name = name
        self.class_raw = class_raw
        self.sd = sd
        self.timestamp = timestamp
        self.flags = flags
        self.user_flags = user_flags
        self._values: dict[str, Value] = {}
        self._children: dict[str, Node] = {}

    # values
    def set_value(self, name: str, vtype: int, data: bytes) -> None:
        self._values[name_key(name)] = Value(name, vtype, bytes(data))

    def delete_value(self, name: str) -> None:
        self._values.pop(name_key(name), None)

    def value(self, name: str) -> Optional[Value]:
        return self._values.get(name_key(name))

    def iter_values(self) -> Iterable[Value]:
        return list(self._values.values())

    # children
    def add(self, node: Node) -> Node:
        k = name_key(node.name)
        if k in self._children:
            raise KeyError(f"{node.name!r} already exists under {self.name!r}")
        self._children[k] = node
        return node

    def put(self, node: Node) -> Node:
        """Add or replace a whole child subtree (same contract as Overlay.put)."""
        self._children[name_key(node.name)] = node
        return node

    def child(self, name: str) -> Optional[Node]:
        return self._children.get(name_key(name))

    def ensure(self, name: str, **kw) -> "MemKey":
        c = self.child(name)
        if c is None:
            c = self.add(MemKey(name, sd=kw.pop("sd", self.sd), timestamp=kw.pop("timestamp", self.timestamp), **kw))
        if not isinstance(c, MemKey):
            raise TypeError(f"{name!r} is not a MemKey")
        return c

    def ensure_path(self, path: str, **kw) -> "MemKey":
        k: MemKey = self
        for part in [p for p in path.split("\\") if p]:
            k = k.ensure(part, **kw)
        return k

    def delete(self, name: str) -> None:
        self._children.pop(name_key(name), None)

    def iter_children(self) -> Iterable[Node]:
        return list(self._children.values())


class Overlay:
    """Copy-on-write view over `base` (any Node)."""

    def __init__(self, base: Node, *, name: Optional[str] = None):
        self.base = base
        self._name = name
        self._attrs: dict[str, object] = {}
        self._values: dict[str, object] = {}      # name_key -> Value | DELETED
        self._children: dict[str, object] = {}    # name_key -> Node | DELETED
        self._base_children: Optional[dict[str, Node]] = None

    # attributes (fall through to base)
    @property
    def name(self) -> str:
        return self._name if self._name is not None else self.base.name

    @name.setter
    def name(self, v: str) -> None:
        self._name = v

    def __getattr__(self, attr: str):
        if attr in ("class_raw", "sd", "timestamp", "flags", "user_flags"):
            d = self.__dict__.get("_attrs", {})
            if attr in d:
                return d[attr]
            return getattr(self.base, attr)
        raise AttributeError(attr)

    def set_attr(self, attr: str, value) -> None:
        assert attr in ("class_raw", "sd", "timestamp", "flags", "user_flags")
        self._attrs[attr] = value

    # values
    def set_value(self, name: str, vtype: int, data: bytes) -> None:
        self._values[name_key(name)] = Value(name, vtype, bytes(data))

    def delete_value(self, name: str) -> None:
        self._values[name_key(name)] = DELETED

    def value(self, name: str) -> Optional[Value]:
        k = name_key(name)
        if k in self._values:
            v = self._values[k]
            return None if v is DELETED else v  # type: ignore[return-value]
        for v in self.base.iter_values():
            if name_key(v.name) == k:
                return v
        return None

    def iter_values(self) -> Iterable[Value]:
        out: list[Value] = []
        seen: set[str] = set()
        for v in self.base.iter_values():
            k = name_key(v.name)
            seen.add(k)
            if k in self._values:
                nv = self._values[k]
                if nv is not DELETED:
                    out.append(nv)  # type: ignore[arg-type]
            else:
                out.append(v)
        for k, nv in self._values.items():
            if k not in seen and nv is not DELETED:
                out.append(nv)  # type: ignore[arg-type]
        return out

    # children
    def _bc(self) -> dict[str, Node]:
        if self._base_children is None:
            self._base_children = {name_key(c.name): c for c in self.base.iter_children()}
        return self._base_children

    def child(self, name: str) -> Optional[Node]:
        """Writable child: base children are wrapped in an Overlay on first access."""
        k = name_key(name)
        if k in self._children:
            c = self._children[k]
            return None if c is DELETED else c  # type: ignore[return-value]
        b = self._bc().get(k)
        if b is None:
            return None
        ov = Overlay(b)
        self._children[k] = ov
        return ov

    def put(self, node: Node) -> Node:
        """Add or replace a whole child subtree."""
        self._children[name_key(node.name)] = node
        return node

    def ensure(self, name: str) -> Node:
        c = self.child(name)
        if c is None:
            c = self.put(MemKey(name, sd=self.sd, timestamp=self.timestamp))
        return c

    def ensure_path(self, path: str) -> Node:
        k: Node = self
        for part in [p for p in path.split("\\") if p]:
            k = k.ensure(part)  # type: ignore[attr-defined]
        return k

    def delete(self, name: str) -> None:
        self._children[name_key(name)] = DELETED

    def iter_children(self) -> Iterable[Node]:
        out: list[Node] = []
        for k, b in self._bc().items():
            if k in self._children:
                c = self._children[k]
                if c is not DELETED:
                    out.append(c)  # type: ignore[arg-type]
            else:
                out.append(b)
        for k, c in self._children.items():
            if k not in self._bc() and c is not DELETED:
                out.append(c)  # type: ignore[arg-type]
        return out


ValueFn = Callable[[str, Value], Optional[Value]]


class Graft:
    """Read-only view of `base` with value_fn applied to every value in the subtree.

    value_fn(path, value) returns the (possibly rewritten) value, or None to drop it.
    `path` is the key path relative to the graft root ('' for the root itself).
    """

    def __init__(self, base: Node, value_fn: Optional[ValueFn] = None, *, name: Optional[str] = None,
                 path: str = "", skip: Optional[Callable[[str], bool]] = None):
        self.base = base
        self.value_fn = value_fn
        self.name = name if name is not None else base.name
        self.path = path
        self.skip = skip
        self.class_raw = base.class_raw
        self.sd = base.sd
        self.timestamp = base.timestamp
        self.flags = base.flags
        self.user_flags = base.user_flags

    def iter_values(self) -> Iterable[Value]:
        if self.value_fn is None:
            return self.base.iter_values()
        out = []
        for v in self.base.iter_values():
            nv = self.value_fn(self.path, v)
            if nv is not None:
                out.append(nv)
        return out

    def iter_children(self) -> Iterator[Node]:
        for c in self.base.iter_children():
            p = c.name if not self.path else self.path + "\\" + c.name
            if self.skip is not None and self.skip(p):
                continue
            yield Graft(c, self.value_fn, path=p, skip=self.skip)


def from_dict(name: str, spec: dict, *, sd: bytes = b"", timestamp: int = 0) -> MemKey:
    """Build a MemKey tree from a nested dict (tests and synthetic fixtures).

    spec keys: 'values': {name: (type, bytes)}, 'keys': {name: spec}, 'class': bytes, 'sd': bytes,
    'flags': int, 'ts': int
    """
    k = MemKey(name, class_raw=spec.get("class"), sd=spec.get("sd", sd), timestamp=spec.get("ts", timestamp),
               flags=spec.get("flags", 0), user_flags=spec.get("user_flags", 0))
    for vn, (vt, vd) in spec.get("values", {}).items():
        k.set_value(vn, vt, vd)
    for cn, cs in spec.get("keys", {}).items():
        k.add(from_dict(cn, cs, sd=k.sd, timestamp=k.timestamp))
    return k


def to_dict(node: Node, *, with_meta: bool = True) -> dict:
    """Inverse of from_dict (for comparisons in tests)."""
    d: dict = {}
    vals = {v.name: (v.type, v.data) for v in node.iter_values()}
    if vals:
        d["values"] = vals
    kids = {c.name: to_dict(c, with_meta=with_meta) for c in node.iter_children()}
    if kids:
        d["keys"] = kids
    if with_meta:
        if node.class_raw:
            d["class"] = node.class_raw
        d["sd"] = node.sd
        d["ts"] = node.timestamp
    return d
