"""Path rewriter (DESIGN §6.4): move references to relocated files and folders to
their x64 location, inside registry strings and text.

The plan decides *what* moves (a relocation map of absolute DOS paths, e.g.
`C:\\Program Files\\Acme` -> `C:\\Program Files (x86)\\Acme`, or
`C:\\Windows\\System32\\acme.ocx` -> `C:\\Windows\\SysWOW64\\acme.ocx`). This module
finds every reference to those paths in a string and rewrites it in the same
*form* it was written in:

- drive paths, with `\\` or `/` (or doubled) separators, quoted or not, with or
  without arguments after them; `\\??\\` and `\\\\?\\` prefixes; `\\SystemRoot\\`;
  `file:///` URLs (`%20` for spaces); `@C:\\...\\x.dll,-101` resource refs;
- env forms: `%ProgramFiles%\\Acme` -> `%ProgramFiles(x86)%\\Acme`,
  `%CommonProgramFiles%` -> `%CommonProgramFiles(x86)%`, `%SystemRoot%` and
  `%SystemDrive%` stay when they still cover the new path;
- 8.3 forms (`C:\\PROGRA~1\\ACME~1\\x.exe`): each component is resolved against the
  *source* volume's real short names, and the result is re-shortened with the
  *target's* real short names. A short name is never guessed (`~N`): if one is
  unknown, the occurrence is left alone and reported in `skipped`.

Matching is by component, against names that exist (source listing) or that
the relocation map implies, longest name first, so `C:\\Program Files\\Acme Tools`
is not mistaken for `C:\\Program Files\\Acme` followed by text. Where that can't
be decided (no listing, unquoted, a space after the name) the occurrence is
skipped and reported, not guessed.

Everything here is pure string work; the plan supplies names via NameOracle.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable, Optional, Protocol

from x2x.core.paths import WinEnv, to_volume_rel

# A path component ends at one of these (or at the end of the string).
BOUNDARY_AFTER = frozenset('\\/"\' \t\r\n\0;,|=<>:)]}*?')
SEPARATORS = "\\/"
MAX_COMPONENT = 255


def _wordish(c: str) -> bool:
    """A character that, before a drive letter or %VAR%, means we're inside another token."""
    return c.isalnum() or c in "_.$\\"


def is_83(name: str) -> bool:
    """True if `name` is a valid 8.3 name as-is (then NTFS stores no separate short name)."""
    if not name or " " in name or name.count(".") > 1:
        return False
    base, _, ext = name.partition(".")
    ok = set("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!#$%&'()-@^_`{}~")
    return 1 <= len(base) <= 8 and len(ext) <= 3 and all(c in ok for c in (base + ext).upper())


# ---------------------------------------------------------------------------
# Name oracles: what's in a directory, with short names
# ---------------------------------------------------------------------------

class NameOracle(Protocol):
    def entries(self, dir_abs: str) -> Optional[list[tuple[str, Optional[str]]]]:
        """[(long name, short name or None)] in a directory (absolute DOS path); None if unknown."""


class SourceNames:
    """NameOracle over a SourceView (the source volume as mounted). Cached per directory."""

    def __init__(self, view, drive: str = "C:"):
        self.view = view
        self.drive = drive.upper()
        self._cache: dict[str, Optional[list[tuple[str, Optional[str]]]]] = {}

    def entries(self, dir_abs: str):
        rel = to_volume_rel(dir_abs, self.drive)
        if rel is None:
            return None
        k = rel.lower()
        if k not in self._cache:
            if rel and not self.view.isdir(rel):
                self._cache[k] = None
            else:
                self._cache[k] = [(n, self.view.short_name(f"{rel}\\{n}" if rel else n)) for n in self.view.listdir(rel)]
        return self._cache[k]


class DictNames:
    """NameOracle from {dir_abs: {long: short_or_None}} (target image metadata, tests)."""

    def __init__(self, tree: dict[str, dict[str, Optional[str]]]):
        self.tree: dict[str, dict[str, Optional[str]]] = {}
        for k, v in tree.items():
            self.tree.setdefault(k.lower().rstrip("\\"), {}).update(v)

    def entries(self, dir_abs: str):
        d = self.tree.get(dir_abs.lower().rstrip("\\"))
        return None if d is None else list(d.items())


class ChainNames:
    """First oracle that knows a name wins; listings are merged."""

    def __init__(self, *oracles: Optional[NameOracle]):
        self.oracles = [o for o in oracles if o is not None]

    def entries(self, dir_abs: str):
        out: dict[str, tuple[str, Optional[str]]] = {}
        known = False
        for o in self.oracles:
            got = o.entries(dir_abs)
            if got is None:
                continue
            known = True
            for long, short in got:
                k = long.lower()
                if k not in out or (out[k][1] is None and short):
                    out[k] = (long, short)
        return list(out.values()) if known else None


def relocated_names(relocations: dict[str, str], src: Optional[NameOracle]) -> DictNames:
    """Target-side names created by the relocations themselves, carrying the source's short
    name (the plan re-sets it after the move, D-005) when the leaf keeps its long name."""
    tree: dict[str, dict[str, Optional[str]]] = {}
    for s, d in relocations.items():
        s, d = s.rstrip("\\"), d.rstrip("\\")
        sdir, sleaf = s.rsplit("\\", 1)
        ddir, dleaf = d.rsplit("\\", 1)
        short = None
        if src is not None and sleaf.lower() == dleaf.lower():
            for long, sn in src.entries(sdir) or []:
                if long.lower() == sleaf.lower():
                    short = sn
                    break
        tree.setdefault(ddir, {})[dleaf] = short
    return DictNames(tree)


# ---------------------------------------------------------------------------
# Results
# ---------------------------------------------------------------------------

@dataclass
class Change:
    before: str          # the substring as written
    after: str           # its replacement
    rule: str            # the relocation (source path) that matched
    note: str = ""

    def as_dict(self) -> dict:
        d = {"before": self.before, "after": self.after, "rule": self.rule}
        if self.note:
            d["note"] = self.note
        return d


@dataclass
class RewriteResult:
    text: str
    changes: list[Change] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)   # matched a relocation, left alone on purpose

    @property
    def changed(self) -> bool:
        return bool(self.changes)


def target_env_x64(src: WinEnv) -> dict[str, str]:
    """What the standard variables mean on the x64 target (same drive, same Windows folder)."""
    drive = src.system_drive
    root = src.get("SystemRoot") or drive + "\\Windows"
    pf, pf86 = drive + "\\Program Files", drive + "\\Program Files (x86)"
    pdata = src.get("ProgramData") or drive + "\\ProgramData"
    return {
        "SystemDrive": drive, "SystemRoot": root, "windir": root,
        "ProgramFiles": pf, "ProgramW6432": pf, "ProgramFiles(x86)": pf86,
        "CommonProgramFiles": pf + "\\Common Files", "CommonProgramW6432": pf + "\\Common Files",
        "CommonProgramFiles(x86)": pf86 + "\\Common Files",
        "ProgramData": pdata, "ALLUSERSPROFILE": pdata,
    }


# Variables whose 32-bit meaning differs on x64: rewrite to the explicit x86 one.
X86_SIBLING = {"PROGRAMFILES": "ProgramFiles(x86)", "COMMONPROGRAMFILES": "CommonProgramFiles(x86)"}
STANDARD_VARS = {"SYSTEMDRIVE", "SYSTEMROOT", "WINDIR", "PROGRAMFILES", "COMMONPROGRAMFILES", "PROGRAMDATA",
                 "ALLUSERSPROFILE", "PUBLIC", "PROGRAMFILES(X86)", "COMMONPROGRAMFILES(X86)", "PROGRAMW6432",
                 "COMMONPROGRAMW6432"}


@dataclass
class _Root:
    abs: str            # absolute path the root stands for ("C:", "C:\\Program Files")
    end: int            # index just past the root text
    style: str          # drive | env | sysroot
    text: str           # the root as written, including any \??\ or file:/// prefix part kept
    url: bool = False
    var: str = ""


@dataclass
class _Comp:
    text: str
    long: str
    short: bool
    sep: str


class PathRewriter:
    """Rewrite references to relocated paths.

    relocations: {source absolute path: target absolute path}.
    env:         the *source* environment (what %ProgramFiles% meant there).
    src_names:   source volume names (long + short), e.g. SourceNames(view).
    dst_names:   target names with short names (WIM metadata + relocated_names(...)).
    """

    def __init__(self, relocations: dict[str, str], env: WinEnv, *, src_names: Optional[NameOracle] = None,
                 dst_names: Optional[NameOracle] = None, target_env: Optional[dict[str, str]] = None):
        self.reloc: dict[str, tuple[str, str]] = {}
        for s, d in relocations.items():
            s, d = s.replace("/", "\\").rstrip("\\"), d.replace("/", "\\").rstrip("\\")
            self.reloc[s.lower()] = (s, d)
        self.env = env
        self.src_names = src_names
        self.dst_names = dst_names
        tenv = target_env or target_env_x64(env)
        self.tenv = {k.upper(): (k, v.rstrip("\\")) for k, v in tenv.items()}
        self._implied: dict[str, dict[str, str]] = {}
        for s, _ in self.reloc.values():
            parts = s.split("\\")
            for i in range(1, len(parts)):
                self._implied.setdefault("\\".join(parts[:i]).lower(), {})[parts[i].lower()] = parts[i]
        self._index_cache: dict[str, tuple[dict[str, tuple[str, bool]], bool]] = {}

    # -- lookups ---------------------------------------------------------------
    def relocated(self, abs_path: str) -> Optional[str]:
        """Map one normalized absolute path through the relocation table (longest prefix)."""
        p = abs_path.replace("/", "\\").rstrip("\\")
        low = p.lower()
        parts = low.split("\\")
        for n in range(len(parts), 0, -1):
            k = "\\".join(parts[:n])
            if k in self.reloc:
                return self.reloc[k][1] + p[len(k):]
        return None

    def _index(self, dir_abs: str) -> tuple[dict[str, tuple[str, bool]], bool]:
        """{lowercase text: (long name, is_short)} for names in dir_abs; second item: listing was real."""
        k = dir_abs.lower()
        if k not in self._index_cache:
            idx: dict[str, tuple[str, bool]] = {}
            got = self.src_names.entries(dir_abs) if self.src_names else None
            for long, short in got or []:
                idx.setdefault(long.lower(), (long, False))
                if short and short.lower() != long.lower():
                    idx.setdefault(short.lower(), (long, True))
            for low, long in self._implied.get(k, {}).items():
                idx.setdefault(low, (long, False))
            self._index_cache[k] = (idx, got is not None)
        return self._index_cache[k]

    def _dst_short(self, dir_abs: str, long: str) -> Optional[str]:
        for ln, sn in (self.dst_names.entries(dir_abs) if self.dst_names else None) or []:
            if ln.lower() == long.lower():
                return sn
        return None

    # -- scanning ----------------------------------------------------------------
    def _root_at(self, s: str, i: int) -> Optional[_Root]:
        if i > 0 and _wordish(s[i - 1]):
            return None
        c = s[i]
        if c == "\\":
            for pre in ("\\??\\", "\\\\?\\"):
                if s.startswith(pre, i):
                    j = i + len(pre)
                    if j + 1 < len(s) and s[j].isalpha() and s[j + 1] == ":" and (j + 2 == len(s) or s[j + 2] in SEPARATORS):
                        return _Root(s[j:j + 2].upper(), j + 2, "drive", s[i:j + 2])
                    return None
            if s[i:i + 11].lower() == "\\systemroot" and (i + 11 == len(s) or s[i + 11] in SEPARATORS):
                sr = self.env.get("SystemRoot")
                if sr:
                    return _Root(sr.rstrip("\\"), i + 11, "sysroot", s[i:i + 11])
            return None
        if c == "%":
            j = s.find("%", i + 1)
            if j > i + 1:
                name = s[i + 1:j]
                val = self.env.get(name)
                if val and len(val) >= 2 and val[1] == ":":
                    return _Root(val.replace("/", "\\").rstrip("\\"), j + 1, "env", s[i:j + 1], var=name)
            return None
        if c.isalpha() and i + 1 < len(s) and s[i + 1] == ":" and (i + 2 == len(s) or s[i + 2] in SEPARATORS):
            url = i >= 8 and s[i - 8:i].lower() == "file:///"
            return _Root(s[i:i + 2].upper(), i + 2, "drive", s[i:i + 2], url=url)
        return None

    def _match_component(self, s: str, pos: int, cur: str, url: bool) -> Optional[tuple[str, str, bool]]:
        """Longest name in `cur` that s[pos:] starts with, ending at a boundary."""
        idx, _ = self._index(cur)
        if not idx:
            return None
        n = len(s)
        lim = min(n, pos + MAX_COMPONENT * (3 if url else 1))
        ends = [e for e in range(pos + 1, lim + 1) if e == n or s[e] in BOUNDARY_AFTER]
        for e in reversed(ends):
            text = s[pos:e]
            key = (_url_unquote(text) if url else text).lower()
            hit = idx.get(key)
            if hit:
                return text, hit[0], hit[1]
        return None

    def rewrite(self, s: str) -> RewriteResult:
        res = RewriteResult(s)
        if not self.reloc or not s:
            return res
        out: list[str] = []
        i, n = 0, len(s)
        while i < n:
            root = self._root_at(s, i) if s[i] in "%\\" or s[i].isalpha() else None
            if root is None:
                out.append(s[i])
                i += 1
                continue
            cur, pos = root.abs, root.end
            comps: list[_Comp] = []
            match_at = 0 if cur.lower() in self.reloc else -1
            while pos < n and s[pos] in SEPARATORS and cur.lower() in self._implied:
                sep_end = pos
                while sep_end < n and s[sep_end] in SEPARATORS:
                    sep_end += 1
                m = self._match_component(s, sep_end, cur, root.url)
                if m is None:
                    break
                text, long, short = m
                comps.append(_Comp(text, long, short, s[pos:sep_end]))
                cur = cur + "\\" + long
                pos = sep_end + len(text)
                if cur.lower() in self.reloc:
                    match_at = len(comps)
            if match_at < 0 or (match_at == 0 and root.style == "env" and root.var.upper() not in STANDARD_VARS):
                # nothing relocated here (or a custom variable whose own definition gets rewritten)
                end = max(pos, root.end)
                out.append(s[i:end])
                i = end
                continue
            used = comps[:match_at]
            end = root.end + sum(len(c.sep) + len(c.text) for c in used)
            before = s[i:end]
            src_abs = root.abs + "".join("\\" + c.long for c in used)
            rule, dst_abs = self.reloc[src_abs.lower()]
            if end < n and s[end] in " \t" and not self._index(src_abs.rsplit("\\", 1)[0])[1] and used:
                res.skipped.append(f"{before!r}: unquoted and followed by a space, and the source folder "
                                   "listing is unavailable to tell where the name ends")
                out.append(before)
                i = end
                continue
            after, note = self._render(root, used, dst_abs, res)
            if after is None:
                out.append(before)
            else:
                out.append(after)
                res.changes.append(Change(before, after, rule, note))
            i = end
        res.text = "".join(out)
        return res

    # -- rendering -----------------------------------------------------------------
    def _render(self, root: _Root, used: list[_Comp], dst_abs: str, res: RewriteResult) -> tuple[Optional[str], str]:
        sep = used[0].sep if used else ("/" if root.url else "\\")
        note = ""
        prefix, base = None, None
        if root.style == "env":
            var = root.var.upper()
            for cand in (var, X86_SIBLING.get(var, "").upper()):
                if cand and cand in self.tenv and _under(dst_abs, self.tenv[cand][1]):
                    prefix = root.text if cand == var else f"%{self.tenv[cand][0]}%"
                    base = self.tenv[cand][1]
                    break
            if prefix is None:
                note = f"%{root.var}% no longer covers the new location; written as a drive path"
        elif root.style == "sysroot":
            sr = self.tenv.get("SYSTEMROOT", ("", ""))[1]
            if _under(dst_abs, sr):
                prefix, base = root.text, sr
            else:
                note = "\\SystemRoot no longer covers the new location; written as a drive path"
        if prefix is None:
            drive_at = len(root.text) - 2 if root.style == "drive" else -1
            keep = root.text[:drive_at] if drive_at > 0 else ""
            letter = root.text[drive_at:drive_at + 2] if drive_at >= 0 and root.text[drive_at:drive_at + 2].upper() == dst_abs[:2].upper() else dst_abs[:2]
            prefix, base = keep + letter, dst_abs[:2]
        parts = [p for p in dst_abs[len(base):].split("\\") if p]
        same_shape = len(parts) == len(used)
        any_short = any(c.short for c in used)
        out = prefix
        cur = base
        for k, p in enumerate(parts):
            orig = used[k] if same_shape else None
            want_short = orig.short if orig else any_short
            if orig and not orig.short and orig.long.lower() == p.lower():
                name = orig.text                         # unchanged component: keep how it was written
            elif want_short:
                sn = self._dst_short(cur, p)
                if sn:
                    name = sn
                elif is_83(p):
                    name = p
                else:
                    res.skipped.append(f"{root.text}{''.join(c.sep + c.text for c in used)}: "
                                       f"the target's short name for {cur}\\{p} is unknown (never guessed)")
                    return None, ""
            else:
                name = p
            if root.url:
                name = _url_quote(name) if not (orig and name == orig.text) else name
            out += sep + name
            cur += "\\" + p
        return out, note

    # -- registry values -------------------------------------------------------------
    def rewrite_value(self, vtype: int, data: bytes) -> tuple[Optional[bytes], RewriteResult]:
        """(new data or None if unchanged, result). REG_SZ(1), REG_EXPAND_SZ(2) and REG_MULTI_SZ(7)
        are rewritten (an odd trailing byte is preserved); other types are only scanned, and a
        mention of a relocated path is reported in `skipped`."""
        if vtype in (1, 2, 7):
            body, tail = (data[:-1], data[-1:]) if len(data) % 2 else (data, b"")
            try:
                text = body.decode("utf-16-le")
            except UnicodeDecodeError:
                return None, RewriteResult("", skipped=["string value is not valid UTF-16; left alone"])
            r = self.rewrite(text)
            if not r.changes:
                return None, r
            return r.text.encode("utf-16-le") + tail, r
        return None, RewriteResult("", skipped=[f"binary data mentions {h}" for h in self.scan_binary(data)])

    def scan_binary(self, data: bytes) -> list[str]:
        """Relocated paths mentioned in binary data (UTF-16LE at either alignment, or 8-bit)."""
        if not data:
            return []
        hay = [data.decode("latin-1").lower()]
        if len(data) >= 2:
            hay += [data.decode("utf-16-le", "replace").lower(), data[1:].decode("utf-16-le", "replace").lower()]
        return sorted({orig for k, (orig, _) in self.reloc.items() if any(k in h for h in hay)})


def _under(path: str, base: str) -> bool:
    p, b = path.lower(), base.lower().rstrip("\\")
    return p == b or p.startswith(b + "\\")


def _url_unquote(s: str) -> str:
    from urllib.parse import unquote
    return unquote(s)


def _url_quote(s: str) -> str:
    return s.replace("%", "%25").replace(" ", "%20").replace("#", "%23")


def rewrite_all(rw: PathRewriter, items: Iterable[str]) -> list[RewriteResult]:
    return [rw.rewrite(x) for x in items]
