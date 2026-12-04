#!/usr/bin/env python3
"""Build x2x-portable-<arch>.zip: Windows embeddable Python + the x2x package + launchers.

  python3 tools/package/build_portable.py --arch x86 --out dist/
  python3 tools/package/build_portable.py --arch amd64 --out dist/ --python-zip ~/Downloads/python-3.12.8-embed-amd64.zip

x86 is for `assess --live` on the 32-bit source PC (unzip anywhere, run assess-live.cmd elevated).
amd64 is what the WinPE build (tools/winpe/Build-X2XWinPE.ps1) puts on the boot image.

Runs anywhere with Python 3.11+ (Linux, Windows). Downloads are verified against
tools/package/pins.json; a mismatch aborts. The output zip is deterministic for the same inputs.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import sys
import urllib.request
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.normpath(os.path.join(HERE, "..", ".."))
FIXED_TIME = (2020, 1, 1, 0, 0, 0)

X2X_CMD = '@echo off\r\n"%~dp0python\\python.exe" -m x2x %*\r\n'
ASSESS_CMD = (
    "@echo off\r\n"
    "rem Read-only assessment of THIS PC. Run from an elevated prompt (right-click, Run as administrator).\r\n"
    "net session >nul 2>&1 || (echo Run this as administrator. & pause & exit /b 1)\r\n"
    '"%~dp0python\\python.exe" -m x2x assess --live --timestamp --json "%~dp0x2x-assessment.json" '
    '--html "%~dp0x2x-assessment.html" %*\r\n'
    "set rc=%errorlevel%\r\n"
    'echo.\r\necho Report: "%~dp0x2x-assessment.html"\r\n'
    "pause\r\nexit /b %rc%\r\n"
)
README = """x2x portable ({arch})

  x2x.cmd ...            run any x2x command (x2x.cmd --help)
  assess-live.cmd        read-only assessment of this PC (run elevated);
                         writes x2x-assessment.html/.json next to this file

Nothing here installs anything or changes the PC. Delete the folder when done.
Python {pyver} embeddable (python.org) + x2x {x2xver}.
"""


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def fetch(url: str, want: str, local: str | None) -> bytes:
    if local:
        with open(local, "rb") as f:
            data = f.read()
    else:
        print(f"downloading {url}", file=sys.stderr)
        with urllib.request.urlopen(url, timeout=120) as r:
            data = r.read()
    got = sha256(data)
    if got != want:
        raise SystemExit(f"SHA-256 mismatch for {local or url}:\n  expected {want}\n  got      {got}")
    return data


def x2x_files() -> list[tuple[str, bytes]]:
    out = []
    root = os.path.join(REPO, "x2x")
    for dp, dns, fns in os.walk(root):
        dns[:] = sorted(d for d in dns if d != "__pycache__")
        for fn in sorted(fns):
            if fn.endswith((".pyc", ".pyo")):
                continue
            p = os.path.join(dp, fn)
            rel = os.path.relpath(p, REPO).replace(os.sep, "/")
            with open(p, "rb") as f:
                out.append((rel, f.read()))
    return out


def x2x_version() -> str:
    sys.path.insert(0, REPO)
    try:
        from x2x import __version__
        return __version__
    finally:
        sys.path.pop(0)


def build(arch: str, out_dir: str, python_zip: str | None) -> str:
    with open(os.path.join(HERE, "pins.json"), encoding="utf-8") as f:
        pins = json.load(f)
    py = pins["python"]
    spec = py["files"][arch]
    pydata = fetch(spec["url"], spec["sha256"], python_zip)
    entries: list[tuple[str, bytes]] = []
    with zipfile.ZipFile(io.BytesIO(pydata)) as z:
        for info in sorted(z.infolist(), key=lambda i: i.filename):
            if info.is_dir():
                continue
            data = z.read(info)
            if info.filename.lower() == py["pth"].lower():
                # the embeddable distribution ignores PYTHONPATH; its ._pth file is the path
                lines = [ln for ln in data.decode("utf-8").splitlines() if ln.strip() and not ln.startswith("#")]
                data = ("\r\n".join(lines + ["..\\app"]) + "\r\n").encode("utf-8")
            entries.append((f"python/{info.filename}", data))
    entries += [(f"app/{rel}", data) for rel, data in x2x_files()]
    ver = x2x_version()
    entries += [("x2x.cmd", X2X_CMD.encode()), ("assess-live.cmd", ASSESS_CMD.encode()),
                ("README.txt", README.format(arch=arch, pyver=py["version"], x2xver=ver).replace("\n", "\r\n").encode())]
    os.makedirs(out_dir, exist_ok=True)
    path = os.path.join(out_dir, f"x2x-portable-{arch}.zip")
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in sorted(entries):
            zi = zipfile.ZipInfo(f"x2x/{name}", FIXED_TIME)
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.external_attr = 0o644 << 16
            z.writestr(zi, data)
    with open(path, "rb") as f:
        digest = sha256(f.read())
    print(f"{path}  {os.path.getsize(path)} bytes  sha256 {digest}")
    return path


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--arch", choices=["x86", "amd64"], required=True)
    ap.add_argument("--out", default=os.path.join(REPO, "dist"))
    ap.add_argument("--python-zip", help="use this embeddable zip instead of downloading (still hash-checked)")
    a = ap.parse_args(argv)
    build(a.arch, a.out, a.python_zip)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
