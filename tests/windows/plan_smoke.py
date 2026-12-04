"""Real-hive smoke test for the M3 registry builds (run by .github/workflows/windows.yml).

Saves the runner's own HKLM\\SOFTWARE and HKLM\\SYSTEM and makes a stand-in "x64 image"
from each by deleting the third-party parts:
  SOFTWARE: uninstall entries and top-level vendor keys whose values point into Program Files;
  SYSTEM:   Win32 services whose ImagePath is under Program Files (in every control set).
SoftwareBuild / SystemBuild then carry those back from the saved hive, with Program Files
relocated to Program Files (x86), boot key transplanted and the first-boot launcher armed.
Both hives are written with x2x's writer, re-read with x2x's reader, and loaded by Windows
(RegLoadKey, which runs the kernel's full hive check). Every key the build changed is read
back through the Windows API and compared with x2x's reader, value by value.

    python tests/windows/plan_smoke.py OUTDIR                              # Windows, admin
    python tests/windows/plan_smoke.py OUTDIR --software F --system F      # anywhere: no Windows load

Exit 0 = Windows loaded both hives and agreed on every changed key. Writes OUTDIR/plan-smoke.json.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from x2x.core.paths import WinEnv  # noqa: E402
from x2x.core.rewrite import PathRewriter  # noqa: E402
from x2x.hive.regf import Hive, name_key, write_hive  # noqa: E402
from x2x.hive.tree import DELETED, Overlay  # noqa: E402
from x2x.plan.software import SoftwareBuild  # noqa: E402
from x2x.plan.bootkey import control_sets  # noqa: E402
from x2x.plan.system import SystemBuild  # noqa: E402

RELOCS = {"C:\\Program Files": "C:\\Program Files (x86)"}
LAUNCHER = 'cmd.exe /c "C:\\$X2X\\state\\firstboot\\firstboot.cmd"'
PF = "\\program files\\"
UNINSTALL = "Microsoft\\Windows\\CurrentVersion\\Uninstall"
NOT_VENDOR = {name_key(n) for n in ("Classes", "Clients", "Microsoft", "Policies", "RegisteredApplications",
                                    "WOW6432Node", "ODBC", "Setup", "DefaultUserEnvironment", "Partner", "OEM")}
MAX_UNINSTALL, MAX_VENDOR = 40, 15
MAX_CHECK_KEYS = 20000


def log(*a):
    print(*a, flush=True)


# ---------------------------------------------------------------------------
# Build the stand-in image
# ---------------------------------------------------------------------------

def _mentions_pf(node, budget=2000) -> bool:
    stack = [node]
    while stack and budget > 0:
        k = stack.pop()
        budget -= 1
        for v in k.iter_values():
            if v.type in (1, 2, 7) and PF in v.data.decode("utf-16-le", "replace").lower():
                return True
        stack.extend(k.iter_children())
    return False


def software_target(src_root) -> tuple[Overlay, list[str]]:
    tgt = Overlay(src_root)
    removed: list[str] = []
    un = tgt
    for part in UNINSTALL.split("\\"):
        un = un.child(part) if un is not None else None
    if un is not None:
        for c in sorted(un.iter_children(), key=lambda c: name_key(c.name)):
            if len([r for r in removed if r.startswith(UNINSTALL)]) >= MAX_UNINSTALL:
                break
            if _mentions_pf(c, 50):
                un.delete(c.name)
                removed.append(f"{UNINSTALL}\\{c.name}")
    n = 0
    for c in sorted(src_root.iter_children(), key=lambda c: name_key(c.name)):
        if n >= MAX_VENDOR or name_key(c.name) in NOT_VENDOR:
            continue
        if _mentions_pf(c):
            tgt.delete(c.name)
            removed.append(c.name)
            n += 1
    return tgt, removed


def system_target(src_root) -> tuple[Overlay, list[str]]:
    tgt = Overlay(src_root)
    removed: list[str] = []
    for cs in control_sets(src_root):
        csn = tgt.child(cs)
        svcs = csn.child("Services") if csn is not None else None
        if svcs is None:
            continue
        for s in sorted(svcs.iter_children(), key=lambda c: name_key(c.name)):
            typ = s.value("Type") if hasattr(s, "value") else None
            img = s.value("ImagePath") if hasattr(s, "value") else None
            if typ is None or img is None or len(typ.data) < 4:
                continue
            t = int.from_bytes(typ.data[:4], "little")
            if t & 0x30 and PF in img.data.decode("utf-16-le", "replace").lower() \
                    and "svchost.exe" not in img.data.decode("utf-16-le", "replace").lower():
                svcs.delete(s.name)
                removed.append(f"{cs}\\Services\\{s.name}")
    return tgt, removed


# ---------------------------------------------------------------------------
# Windows side
# ---------------------------------------------------------------------------

def windows_check(path: str, changed: list[str], ours: Hive) -> dict:
    """Load `path` with RegLoadKey and compare each changed key (values, class) with x2x's reader."""
    import ctypes
    from ctypes import wintypes

    from tests.windows.test_regf_windows import HKEY, KEY_ALL_ACCESS, adv, info, loaded_hive

    def win_values(hk):
        cls, nsub, nval, maxvn, maxvd = info(hk)
        vals = {}
        for i in range(nval):
            name = ctypes.create_unicode_buffer(maxvn + 2)
            nn = wintypes.DWORD(maxvn + 2)
            data = (ctypes.c_ubyte * (maxvd + 1))()
            nd = wintypes.DWORD(maxvd + 1)
            t = wintypes.DWORD()
            rc = adv.RegEnumValueW(hk, i, name, ctypes.byref(nn), None, ctypes.byref(t), data, ctypes.byref(nd))
            if rc:
                raise OSError(rc, f"RegEnumValueW: {ctypes.FormatError(rc)}")
            vals[name_key(name.value)] = (t.value, bytes(data[:nd.value]))
        return cls or None, nsub, vals

    res = {"checked_keys": 0, "mismatches": [], "root_subkeys": None}
    t0 = time.time()
    with loaded_hive(path) as root:
        _, nsub, _ = win_values(root)
        res["root_subkeys"] = nsub
        if nsub != len(ours.root.subkeys()):
            res["mismatches"].append({"key": "", "what": f"root subkeys: windows {nsub}, x2x {len(ours.root.subkeys())}"})
        for p in changed[:MAX_CHECK_KEYS]:
            k = ours.key(p) if p else ours.root
            if k is None:
                res["mismatches"].append({"key": p, "what": "missing in x2x reader"})
                continue
            hk = HKEY()
            rc = adv.RegOpenKeyExW(root, p, 0, KEY_ALL_ACCESS, ctypes.byref(hk)) if p else 0
            if rc:
                res["mismatches"].append({"key": p, "what": f"RegOpenKeyExW: {ctypes.FormatError(rc)}"})
                continue
            try:
                cls, wsub, wvals = win_values(hk if p else root)
            finally:
                if p:
                    adv.RegCloseKey(hk)
            mine = {name_key(v.name): (v.type, v.data) for v in k.values()}
            if wvals != mine:
                diff = sorted(n for n in set(wvals) | set(mine) if wvals.get(n) != mine.get(n))
                res["mismatches"].append({"key": p, "what": "values differ", "names": diff[:20]})
            if (cls or None) != k.class_name or wsub != len(k.subkeys()):
                res["mismatches"].append({"key": p, "what": f"class/subkeys: windows {cls!r}/{wsub}, "
                                                            f"x2x {k.class_name!r}/{len(k.subkeys())}"})
            res["checked_keys"] += 1
    res["seconds"] = round(time.time() - t0, 1)
    return res


# ---------------------------------------------------------------------------
# Run
# ---------------------------------------------------------------------------

def reg_save(key: str, dst: Path) -> None:
    if dst.exists():
        dst.unlink()
    r = subprocess.run(["reg", "save", key, str(dst), "/y"], capture_output=True, text=True)
    if r.returncode:
        raise SystemExit(f"reg save {key} failed: {r.stdout}{r.stderr}")


def touched(build, back: Hive) -> tuple[list[str], list[str]]:
    """Walk the build and the re-read hive side by side, following only what the build touched
    (Overlay nodes it changed; subtrees it put in whole are walked entirely). Returns the touched
    key paths and the ones whose values or subkey count differ after the write."""
    paths: list[str] = []
    bad: list[str] = []
    stack = [("", build, back.root)]
    while stack:
        p, a, b = stack.pop()
        ov = isinstance(a, Overlay)
        if not ov or a._values or a._attrs:
            paths.append(p)
            va = {name_key(v.name): (v.type, bytes(v.data)) for v in a.iter_values()}
            vb = {name_key(v.name): (v.type, v.data) for v in b.values()}
            if va != vb or len(list(a.iter_children())) != b.subkey_count:
                bad.append(f"{p}: differs after write")
        kids = [c for c in a._children.values() if c is not DELETED] if ov else list(a.iter_children())
        if not kids:
            continue
        bk = {name_key(k.name): k for k in b.subkeys()}
        for c in kids:
            cp = f"{p}\\{c.name}" if p else c.name
            kb = bk.get(name_key(c.name))
            if kb is None:
                bad.append(f"{cp}: missing in the written hive")
            else:
                stack.append((cp, c, kb))
    return paths, bad


def one(name: str, src: Hive, out_dir: Path, on_windows: bool) -> dict:
    rw = PathRewriter(RELOCS, WinEnv.defaults_x86())
    r: dict = {"source_bytes": len(src.buf)}
    arm = False
    t = time.time()

    def lap(what: str) -> float:
        nonlocal t
        dt = round(time.time() - t, 1)
        log(f"  {name}: {what} in {dt}s")
        t = time.time()
        return dt

    log(f"{name}: {r['source_bytes'] / 2**20:.1f} MiB")
    if name == "SOFTWARE":
        tgt, removed = software_target(src.root)
    else:
        tgt, removed = system_target(src.root)
    r["removed_from_target"] = len(removed)
    r["target_seconds"] = lap(f"stand-in image (removed {len(removed)} keys)")
    if name == "SOFTWARE":
        build, rep = SoftwareBuild(src.root, tgt, rewriter=rw, timestamp=src.base.timestamp).run()
    else:
        arm = src.root.subkey("Setup") is not None      # synthetic test hives have none
        build, rep = SystemBuild(src.root, tgt, rewriter=rw, timestamp=src.base.timestamp,
                                 launcher=LAUNCHER if arm else None).run()
    r["ops"] = len(rep["ops"])
    r["ops_by_kind"] = {}
    for o in rep["ops"]:
        r["ops_by_kind"][o["op"]] = r["ops_by_kind"].get(o["op"], 0) + 1
    r["rewrites"] = len(rep["rewrites"])
    r["binary_mentions"] = len(rep["binary_mentions"])
    r["build_seconds"] = lap(f"build: {r['ops']} ops, {r['rewrites']} rewrites")
    data = write_hive(build, timestamp=src.base.timestamp, template=src.base)
    r["output_bytes"] = len(data)
    path = out_dir / f"{name}.x2x"
    path.write_bytes(data)
    (out_dir / f"build-{name}.json").write_text(json.dumps(rep, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    r["write_seconds"] = lap(f"write: {len(data) / 2**20:.1f} MiB")
    back = Hive(data)
    paths, rt = touched(build, back)
    paths.sort(key=name_key)
    r["changed_keys"] = len(paths)
    r["roundtrip_ok"] = not rt
    r["roundtrip_problems"] = rt[:20]
    r["roundtrip_seconds"] = lap(f"re-read {len(paths)} touched keys, {len(rt)} differ")
    if name == "SYSTEM" and arm:
        setup = back.key("Setup")
        cmd = setup.value("CmdLine") if setup is not None else None
        r["launcher_armed"] = cmd is not None and cmd.data.decode("utf-16-le").rstrip("\0") == LAUNCHER
    if on_windows:
        r["windows"] = windows_check(str(path), paths, back)
        lap(f"Windows load + compare: {r['windows']['checked_keys']} keys, {len(r['windows']['mismatches'])} mismatches")
    return r


def problems(r: dict) -> list[str]:
    out = []
    for name, x in r.items():
        if not x["roundtrip_ok"]:
            out.append(f"{name}: written hive differs from the build overlay: {x['roundtrip_problems'][:5]}")
        if x["rewrites"] == 0 or x["ops"] == 0:
            out.append(f"{name}: build did nothing (ops {x['ops']}, rewrites {x['rewrites']}): smoke test is vacuous")
        if name == "SYSTEM" and x.get("launcher_armed") is False:
            out.append("SYSTEM: Setup\\CmdLine is not the launcher")
        w = x.get("windows")
        if w:
            for m in w["mismatches"][:20]:
                out.append(f"{name}: {m}")
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("out")
    ap.add_argument("--software", help="use this SOFTWARE hive instead of reg save (no Windows load)")
    ap.add_argument("--system", help="use this SYSTEM hive instead of reg save (no Windows load)")
    a = ap.parse_args(argv)
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    given = {"SOFTWARE": a.software, "SYSTEM": a.system}
    on_windows = sys.platform == "win32" and not any(given.values())
    results = {}
    for name in ("SOFTWARE", "SYSTEM"):
        p = given[name]
        if p is None:
            if sys.platform != "win32":
                ap.error(f"--{name.lower()} is required off Windows")
            p = str(out / f"{name}.saved")
            reg_save(f"HKLM\\{name}", Path(p))
        results[name] = one(name, Hive.open(p), out, on_windows)
    bad = problems(results)
    doc = {"schema": "x2x.plan-smoke", "version": 1, "windows_load": on_windows, "hives": results, "problems": bad}
    (out / "plan-smoke.json").write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    for b in bad:
        log("PROBLEM:", b)
    log("plan smoke:", "ok" if not bad else f"{len(bad)} problem(s)")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
