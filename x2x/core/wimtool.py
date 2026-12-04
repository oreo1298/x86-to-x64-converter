"""wimlib-imagex as a subprocess: list a WIM image and extract files from it (D-004).

The same CLI exists on Linux (distribution package) and in the x2x WinPE
(`X:\\x2x\\wimlib\\wimlib-imagex.exe`, pinned in tools/package/pins.json), so this
module is platform-neutral. Applying the image is the offline stage's job (M4).
"""
from __future__ import annotations

import os
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Optional

ATTR_DIRECTORY = 0x10
ATTR_REPARSE = 0x400


class WimError(Exception):
    pass


@dataclass(frozen=True)
class WimEntry:
    path: str                  # volume-relative, backslashes, no leading separator ('' = root)
    is_dir: bool
    is_reparse: bool = False
    size: int = 0
    short: Optional[str] = None


def find_wimlib() -> Optional[str]:
    """X2X_WIMLIB, then PATH, then the WinPE layout (<x2x>\\wimlib\\ next to the app folder)."""
    env = os.environ.get("X2X_WIMLIB")
    if env and Path(env).is_file():
        return env
    for name in ("wimlib-imagex", "wimlib-imagex.exe"):
        p = shutil.which(name)
        if p:
            return p
    here = Path(__file__).resolve()
    for up in here.parents[:5]:
        p = up / "wimlib" / "wimlib-imagex.exe"
        if p.is_file():
            return str(p)
    return None


def _run(args: list[str], wimlib: Optional[str]) -> str:
    exe = wimlib or find_wimlib()
    if exe is None:
        raise WimError("wimlib-imagex not found (install wimlib, or set X2X_WIMLIB)")
    r = subprocess.run([exe, *args], capture_output=True, text=True, encoding="utf-8", errors="replace")
    if r.returncode != 0:
        raise WimError(f"wimlib-imagex {args[0]} failed ({r.returncode}): {r.stderr.strip()[-500:]}")
    return r.stdout


def parse_detailed(text: str) -> list[WimEntry]:
    """Parse `wimlib-imagex dir --detailed` output."""
    out: list[WimEntry] = []
    cur: dict[str, str] = {}

    def flush() -> None:
        if "Full Path" not in cur:
            return
        p = cur["Full Path"].strip('"').strip("/").replace("/", "\\")
        attrs = int(cur.get("Attributes", "0"), 16)
        size = cur.get("Uncompressed size", "0 bytes").split()[0]
        short = cur.get("Short Name", '""').strip('"') or None
        out.append(WimEntry(p, bool(attrs & ATTR_DIRECTORY), bool(attrs & ATTR_REPARSE),
                            int(size) if size.isdigit() else 0, short))

    for line in text.splitlines():
        if line.startswith("-----"):
            flush()
            cur = {}
            continue
        k, sep, v = line.partition("=")
        if not sep:
            continue
        k = k.strip()
        if k and k not in cur:                 # the first 'Uncompressed size' is the unnamed data stream
            cur[k] = v.strip()
    flush()
    return out


def list_image(wim: str, index: int, *, wimlib: Optional[str] = None) -> list[WimEntry]:
    return parse_detailed(_run(["dir", wim, str(index), "--detailed"], wimlib))


def extract(wim: str, index: int, paths: Iterable[str], dest: str, *, wimlib: Optional[str] = None) -> None:
    """Extract volume-relative paths (e.g. 'Windows\\System32\\config\\SOFTWARE') flat into dest."""
    args = ["extract", wim, str(index)]
    args += ["/" + p.replace("\\", "/").lstrip("/") for p in paths]
    args += [f"--dest-dir={dest}", "--no-acls", "--nullglob"]
    _run(args, wimlib)


def apply(wim: str, index: int, dest: str, *, extra: Iterable[str] = (), wimlib: Optional[str] = None) -> None:
    """Apply an image to `dest`: a directory (WinPE: the drive root) or, on Linux, an unmounted NTFS
    device (NTFS-3G mode, D-003). In directory mode wimlib merges into existing folders without a
    word, so the executor first checks that none of the image's top-level entries exist."""
    _run(["apply", wim, str(index), dest, *extra], wimlib)
