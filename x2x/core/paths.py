"""Windows path handling shared by assess (resolve what a registry path points at) and
the plan's path rewriter (x2x/core/rewrite.py).

Everything works on strings: no Windows APIs. A `WinEnv` carries the source
machine's environment (from its hives), so `%ProgramFiles%` etc. expand to what
the *source* Windows meant, wherever we run.
"""
from __future__ import annotations

import re
from typing import Callable, Optional

_VAR = re.compile(r"%([^%\\/:*?\"<>|\s][^%\\/:*?\"<>|]*)%")


class WinEnv:
    """Case-insensitive environment of the source Windows."""

    def __init__(self, variables: dict[str, str], system_drive: str = "C:"):
        self.vars = {k.upper(): v for k, v in variables.items()}
        self.system_drive = system_drive.upper()

    @classmethod
    def defaults_x86(cls, system_root: str = "C:\\Windows", program_files: str = "C:\\Program Files",
                     program_data: str = "C:\\ProgramData", profiles: str = "C:\\Users") -> "WinEnv":
        drive = system_root[:2].upper()
        v = {
            "SystemDrive": drive, "SystemRoot": system_root, "windir": system_root,
            "ProgramFiles": program_files, "CommonProgramFiles": program_files + "\\Common Files",
            "ProgramData": program_data, "ALLUSERSPROFILE": program_data, "PUBLIC": profiles + "\\Public",
            "ProfilesDirectory": profiles,
        }
        return cls(v, drive)

    def get(self, name: str) -> Optional[str]:
        return self.vars.get(name.upper())

    def expand(self, s: str) -> str:
        for _ in range(5):
            n = _VAR.sub(lambda m: self.vars.get(m.group(1).upper(), m.group(0)), s)
            if n == s:
                break
            s = n
        return s

    def for_user(self, profile: str, sid: Optional[str] = None) -> "WinEnv":
        v = dict(self.vars)
        v.update({"USERPROFILE": profile, "APPDATA": profile + "\\AppData\\Roaming",
                  "LOCALAPPDATA": profile + "\\AppData\\Local", "TEMP": profile + "\\AppData\\Local\\Temp",
                  "TMP": profile + "\\AppData\\Local\\Temp", "HOMEDRIVE": profile[:2], "HOMEPATH": profile[2:]})
        return WinEnv(v, self.system_drive)


def strip_quotes(s: str) -> str:
    s = s.strip()
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        return s[1:-1]
    return s


def normalize(path: str, env: WinEnv, *, relative_to: Optional[str] = None) -> Optional[str]:
    """Turn a registry-style path into an absolute DOS path ("C:\\x\\y"), or None if it isn't one.

    Handles env vars, quotes, NT forms (\\??\\, \\\\?\\, \\SystemRoot\\), rooted paths without a
    drive, and paths relative to `relative_to` (e.g. SystemRoot for driver ImagePaths).
    """
    p = strip_quotes(env.expand(path.strip()))
    if not p:
        return None
    p = p.replace("/", "\\")
    low = p.lower()
    if low.startswith("\\??\\") or low.startswith("\\\\?\\"):
        p = p[4:]
        if p.lower().startswith("unc\\"):
            return None
        low = p.lower()
    if low.startswith("\\systemroot\\") or low == "\\systemroot":
        p = (env.get("SystemRoot") or "C:\\Windows") + p[len("\\systemroot"):]
    elif p.startswith("\\\\"):
        return None                                    # UNC
    elif low.startswith("\\device\\") or low.startswith("\\global??\\"):
        return None
    elif p.startswith("\\"):
        p = env.system_drive + p
    elif len(p) >= 2 and p[1] == ":":
        pass
    elif relative_to:
        p = relative_to.rstrip("\\") + "\\" + p
    else:
        return None
    # collapse . and .. and doubled separators
    drive, rest = p[:2].upper(), p[2:]
    parts: list[str] = []
    for seg in rest.split("\\"):
        if seg in ("", "."):
            continue
        if seg == "..":
            if parts:
                parts.pop()
            continue
        parts.append(seg)
    return drive + "\\" + "\\".join(parts)


def to_volume_rel(abs_path: Optional[str], drive: str = "C:") -> Optional[str]:
    """'C:\\Program Files\\x' -> 'Program Files\\x' if on `drive`, else None."""
    if not abs_path or len(abs_path) < 2 or abs_path[1] != ":":
        return None
    if abs_path[:2].upper() != drive.upper():
        return None
    return abs_path[2:].strip("\\")


def split_command(cmd: str, is_file: Callable[[str], bool]) -> tuple[str, str]:
    """Split a command line into (executable, arguments) the way CreateProcess does.

    `is_file(candidate)` answers whether a DOS path names an existing file. For an
    unquoted path with spaces, CreateProcess tries the shortest prefix first, with and
    without '.exe'.
    """
    s = cmd.strip()
    if not s:
        return "", ""
    if s[0] == '"':
        end = s.find('"', 1)
        if end < 0:
            return s[1:], ""
        return s[1:end], s[end + 1:].strip()
    toks = s.split(" ")
    for i in range(1, len(toks) + 1):
        cand = " ".join(toks[:i])
        if not cand:
            continue
        for c in (cand, cand + ".exe"):
            if is_file(c):
                return c, " ".join(toks[i:]).strip()
    return toks[0], " ".join(toks[1:]).strip()


def basename(path: str) -> str:
    return path.replace("/", "\\").rstrip("\\").rsplit("\\", 1)[-1]


def under(path: str, prefix: str) -> bool:
    """Case-insensitive 'path is prefix or inside prefix' for DOS paths."""
    p, q = path.lower().rstrip("\\"), prefix.lower().rstrip("\\")
    return p == q or p.startswith(q + "\\")

