"""Live assessment on a running Windows (the source PC itself). Verified by Windows CI on x64
(64-bit and 32-bit Python); # UNTESTED-ON-WINDOWS on a real 32-bit Windows 10 until TR-005.

Hives in use can't be read directly, so they're copied with 'reg save' into a
temp folder and the offline collector reads the copies; everything else is read
from the live volume. CPUID, firmware type, BitLocker and the dirty bit come from
the running system. Nothing is written outside the temp folder, which is deleted.

Exercised on every Windows CI run against the x64 runner (expected verdict:
blocked by scope.source_arch); real x86 coverage comes from TR-003.
"""
from __future__ import annotations

import ctypes
import os
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from typing import Optional

from x2x.assess.cpu import CpuFacts, cpuid_live
from x2x.core.srcview import SourceView


class LiveError(Exception):
    pass


@dataclass
class LiveInputs:
    view: SourceView
    hive_overrides: dict[str, str]
    runtime_cpu: Optional[CpuFacts]
    extra_facts: dict
    device_path: Optional[str]
    tmpdir: str
    notes: list[str] = field(default_factory=list)

    def cleanup(self) -> None:
        shutil.rmtree(self.tmpdir, ignore_errors=True)


def _system32() -> str:
    windir = os.environ.get("SystemRoot", "C:\\Windows")
    # A 32-bit Python on 64-bit Windows would be redirected to SysWOW64; Sysnative reaches the real one.
    sysnative = os.path.join(windir, "Sysnative")
    return sysnative if os.path.isdir(sysnative) else os.path.join(windir, "System32")


def _run(args: list[str]) -> tuple[int, str]:
    p = subprocess.run(args, capture_output=True, text=True, errors="replace")
    return p.returncode, (p.stdout or "") + (p.stderr or "")


def _reg_save(key: str, dest: str) -> Optional[str]:
    rc, out = _run([os.path.join(_system32(), "reg.exe"), "save", key, dest, "/y"])
    return None if rc == 0 else out.strip()


def _firmware_type() -> Optional[int]:
    try:
        ft = ctypes.c_uint32()
        if ctypes.windll.kernel32.GetFirmwareType(ctypes.byref(ft)):
            return ft.value if ft.value in (1, 2) else None
    except (AttributeError, OSError):
        pass
    return None


def _physical_drive(letter: str) -> Optional[str]:
    """\\\\.\\PhysicalDriveN holding volume `letter` (IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS)."""
    from ctypes import wintypes
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateFileW.restype = wintypes.HANDLE
    h = k32.CreateFileW(f"\\\\.\\{letter}", 0, 3, None, 3, 0, None)
    if h in (None, wintypes.HANDLE(-1).value):
        return None
    try:
        buf = ctypes.create_string_buffer(1024)
        ret = wintypes.DWORD()
        if not k32.DeviceIoControl(h, 0x00560000, None, 0, buf, len(buf), ctypes.byref(ret), None):
            return None
        n = int.from_bytes(buf.raw[0:4], "little")
        if n < 1:
            return None
        disk = int.from_bytes(buf.raw[8:12], "little")      # first extent: DiskNumber (after 4 bytes padding)
        return f"\\\\.\\PhysicalDrive{disk}"
    finally:
        k32.CloseHandle(h)


def collect_live_inputs() -> LiveInputs:
    if sys.platform != "win32":
        raise LiveError("--live only works on Windows; use --root (and --device) on a mounted volume elsewhere")
    if not ctypes.windll.shell32.IsUserAnAdmin():
        raise LiveError("run from an elevated (Administrator) prompt: reading the registry hives needs it")
    sysdrive = os.environ.get("SystemDrive", "C:")
    windir = os.environ.get("SystemRoot", sysdrive + "\\Windows")
    tmp = tempfile.mkdtemp(prefix="x2x-assess-")
    notes: list[str] = []
    overrides: dict[str, str] = {}
    cfg = os.path.relpath(os.path.join(windir, "System32", "config"), sysdrive + "\\")
    for name, key in (("SYSTEM", "HKLM\\SYSTEM"), ("SOFTWARE", "HKLM\\SOFTWARE"), ("SAM", "HKLM\\SAM"),
                      ("SECURITY", "HKLM\\SECURITY"), ("DEFAULT", "HKU\\.DEFAULT")):
        dest = os.path.join(tmp, name)
        err = _reg_save(key, dest)
        if err:
            notes.append(f"reg save {key} failed: {err}")
        else:
            overrides[f"{cfg}\\{name}"] = dest
    # Loaded user hives (logged-on users) are locked: save them too.
    rc, out = _run([os.path.join(_system32(), "reg.exe"), "query", "HKU"])
    for sid in re.findall(r"^HKEY_USERS\\(S-1-5-21-[\d-]+)\s*$", out, re.M):
        prof = _profile_path(sid)
        if not prof:
            continue
        dest = os.path.join(tmp, f"NTUSER-{sid}.DAT")
        err = _reg_save(f"HKU\\{sid}", dest)
        if err:
            notes.append(f"reg save HKU\\{sid} failed: {err}")
        else:
            overrides[os.path.relpath(os.path.join(prof, "NTUSER.DAT"), sysdrive + "\\")] = dest
    extra: dict = {"firmware_type": _firmware_type(), "power": {"hiberfil": "running"}}
    dirty = _run(["fsutil", "dirty", "query", sysdrive])
    bl = _run([os.path.join(_system32(), "manage-bde.exe"), "-status", sysdrive])
    disk: dict = {"inspected": True, "device": None, "live": True}
    m = re.search(r"Conversion Status:\s*(.+)", bl[1])
    if m:
        disk["bitlocker_conversion"] = m.group(1).strip()
    dev = _physical_drive(sysdrive)
    extra["live_volume"] = {"dirty_query": dirty[1].strip()[:200], "bitlocker": disk.get("bitlocker_conversion")}
    windir = os.environ.get("SystemRoot", sysdrive + "\\Windows")
    sysnative = os.path.join(windir, "Sysnative")
    aliases = {}
    if os.path.isdir(sysnative):           # 32-bit Python on 64-bit Windows (WOW64)
        rel_windir = os.path.relpath(windir, sysdrive + "\\")
        aliases = {rel_windir + "\\System32": sysnative}
        notes.append("32-bit x2x on 64-bit Windows: System32 read through Sysnative")
    return LiveInputs(SourceView(sysdrive + "\\", aliases=aliases), overrides, cpuid_live(), extra, dev, tmp, notes)


def _profile_path(sid: str) -> Optional[str]:
    rc, out = _run([os.path.join(_system32(), "reg.exe"), "query",
                    f"HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\{sid}", "/v", "ProfileImagePath"])
    m = re.search(r"ProfileImagePath\s+REG_\w+\s+(.+)", out)
    return os.path.expandvars(m.group(1).strip()) if m else None


def live_volume_checks(extra: dict) -> list[dict]:
    """Checks only the live system can answer authoritatively (dirty bit, BitLocker)."""
    out = []
    lv = extra.get("live_volume") or {}
    q = (lv.get("dirty_query") or "").lower()
    if "is dirty" in q and "not dirty" not in q:
        out.append({"id": "disk.dirty", "status": "fail", "reason_code": "scope.dirty_volume",
                    "message": "The NTFS volume is marked dirty. Run 'chkdsk C: /f' first. (fsutil dirty query)"})
    bl = (lv.get("bitlocker") or "").lower()
    if bl and "fully decrypted" not in bl:
        out.append({"id": "disk.bitlocker", "status": "fail", "reason_code": "scope.bitlocker",
                    "message": f"BitLocker/device encryption is on ({lv.get('bitlocker')}). Decrypt the OS volume first."})
    return out
