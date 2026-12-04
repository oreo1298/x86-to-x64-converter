"""Offline fact collection from a mounted Windows volume (+ optional raw disk).

Produces a plain-dict `facts` structure consumed by checks.py and inventory.py.
Read-only: dirty hives are recovered in memory, never written back.
"""
from __future__ import annotations

import os
import re
from dataclasses import asdict
from typing import Optional

from x2x.assess import cpu as cpumod
from x2x.core import disk as diskmod
from x2x.core.productkey import decode_product_key, GENERIC_KEYS
from x2x.core.srcview import SourceView
from x2x.hive import logs
from x2x.hive.regf import Hive, HiveError
from x2x.hive.values import get, as_python

SUPPORTED_BUILDS = {
    19045: "Windows 10 22H2",
    19044: "Windows 10 21H2 / LTSC 2021",
    17763: "Windows 10 1809 / LTSC 2019",
    14393: "Windows 10 1607 / LTSB 2016",
}
# Builds we accept as a *source*: 22H2 for all editions, LTSB/LTSC builds only for LTSB/LTSC editions.
LTSC_EDITIONS = {"EnterpriseS", "EnterpriseSN", "IoTEnterpriseS", "EnterpriseSEval"}


class HiveSet:
    """Opens hives from a source view, replaying logs in memory if needed.

    `overrides` maps a volume-relative hive path (any case) to a real file to read
    instead: live mode points SYSTEM etc. at copies made with 'reg save'.
    """

    def __init__(self, view: SourceView, overrides: Optional[dict[str, str]] = None):
        self.view = view
        self.overrides = {k.lower(): v for k, v in (overrides or {}).items()}
        self.status: dict[str, dict] = {}
        self._cache: dict[str, Optional[Hive]] = {}

    def open(self, rel: str, label: Optional[str] = None) -> Optional[Hive]:
        label = label or rel
        if rel in self._cache:
            return self._cache[rel]
        real = self.overrides.get(rel.lower()) or self.view.real(rel)
        h = None
        st: dict = {"path": rel}
        if rel.lower() in self.overrides:
            st["source"] = "live copy (reg save)"
        if real is None:
            st["state"] = "missing"
        else:
            try:
                data = open(real, "rb").read()
                h0 = Hive(data, allow_dirty=True)
                if h0.base.is_dirty or not h0.base.checksum_ok:
                    data, info = logs.recover(real, data)
                    st["state"] = "replayed"
                    st["applied"] = [s for _, s in info.applied]
                    st["notes"] = info.notes
                else:
                    st["state"] = "clean"
                h = Hive(data, path=real)
                st["version"] = f"{h.base.major}.{h.base.minor}"
            except (HiveError, OSError) as e:
                st["state"] = "unreadable"
                st["error"] = str(e)
                h = None
        self.status[label] = st
        self._cache[rel] = h
        return h


def control_set(system: Hive) -> str:
    cur = get(system.key("Select"), "Current", 1) or 1
    return f"ControlSet{cur:03d}"


def collect_offline(view: SourceView, *, device_path: Optional[str] = None, runtime_cpu: Optional[cpumod.CpuFacts] = None,
                    system_partition: Optional[SourceView] = None, same_machine: Optional[bool] = None,
                    hive_overrides: Optional[dict[str, str]] = None, mode: str = "offline") -> dict:
    facts: dict = {"mode": mode, "hives": {}, "problems": []}
    hs = HiveSet(view, hive_overrides)
    win = "Windows"
    if not view.isfile(win + "\\System32\\config\\SYSTEM"):
        facts["windows_found"] = False
        return facts
    facts["windows_found"] = True
    system = hs.open(win + "\\System32\\config\\SYSTEM", "SYSTEM")
    software = hs.open(win + "\\System32\\config\\SOFTWARE", "SOFTWARE")
    for name in ("SAM", "SECURITY", "DEFAULT"):
        hs.open(f"{win}\\System32\\config\\{name}", name)
    facts["_hiveset"] = hs
    facts["_view"] = view
    if system is None or software is None:
        facts["hives"] = hs.status
        return facts
    cs = control_set(system)
    facts["control_set"] = cs
    ccs = lambda p: system.key(cs + "\\" + p)

    # --- OS ---
    cv = software.key("Microsoft\\Windows NT\\CurrentVersion")
    os_f = {k: get(cv, k) for k in ("ProductName", "EditionID", "CompositionEditionID", "CurrentBuild", "CurrentBuildNumber", "UBR",
                                     "DisplayVersion", "ReleaseId", "InstallationType", "BuildLabEx", "BuildBranch", "InstallDate",
                                     "CurrentMajorVersionNumber", "CurrentMinorVersionNumber")}
    try:
        os_f["build"] = int(os_f.get("CurrentBuildNumber") or os_f.get("CurrentBuild") or 0)
    except ValueError:
        os_f["build"] = 0
    os_f["arch"] = (get(ccs("Control\\Session Manager\\Environment"), "PROCESSOR_ARCHITECTURE") or "").lower() or None
    os_f["has_syswow64"] = view.isdir(win + "\\SysWOW64")
    os_f["insider"] = _is_insider(software, os_f)
    dpid = cv.value("DigitalProductId") if cv else None
    if dpid is not None:
        key = decode_product_key(dpid.data)
        os_f["product_key"] = {"present": key is not None, "last5": key[-5:] if key else None,
                               "generic": bool(key and key in GENERIC_KEYS), "_full": key}
    facts["os"] = os_f

    # --- identity ---
    facts["identity"] = {
        "computer_name": get(ccs("Control\\ComputerName\\ComputerName"), "ComputerName"),
        "hostname": get(ccs("Services\\Tcpip\\Parameters"), "Hostname"),
        "domain_suffix": get(ccs("Services\\Tcpip\\Parameters"), "Domain"),
        "time_zone": get(ccs("Control\\TimeZoneInformation"), "TimeZoneKeyName"),
        "machine_guid": get(software.key("Microsoft\\Cryptography"), "MachineGuid"),
        "domain_joined": _domain_joined(hs.open(win + "\\System32\\config\\SECURITY", "SECURITY")),
    }

    # --- power / pending ---
    hiber = None
    if view.isfile("hiberfil.sys"):
        try:
            hiber = diskmod.hiberfil_state(view.read("hiberfil.sys", 4096))
        except OSError as e:
            hiber = f"unreadable: {e}"
    facts["power"] = {
        "hiberboot_enabled": get(ccs("Control\\Session Manager\\Power"), "HiberbootEnabled"),
        "hiberfil": hiber,
    }
    pend = []
    smgr = ccs("Control\\Session Manager")
    for v in ("PendingFileRenameOperations", "PendingFileRenameOperations2"):
        if get(smgr, v):
            pend.append(v)
    if software.key("Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\RebootPending"):
        pend.append("CBS RebootPending")
    if software.key("Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\RebootRequired"):
        pend.append("WindowsUpdate RebootRequired")
    if view.isfile(win + "\\WinSxS\\pending.xml"):
        pend.append("WinSxS\\pending.xml")
    facts["pending"] = pend

    # --- CPU ---
    acpi = system.key(cs + "\\Enum\\ACPI")
    cpu_names = sorted({k.name for k in acpi.subkeys()} if acpi else set())
    cpu_names = [n for n in cpu_names if "_-_x86_Family_" in n or "_-_Intel64_Family_" in n or "_-_AMD64_Family_" in n]
    offline_cpu = cpumod.infer_from_name(cpu_names[0]) if cpu_names else cpumod.CpuFacts("unknown")
    chosen = offline_cpu
    if runtime_cpu is not None:
        same = same_machine
        if same is None and offline_cpu.brand and runtime_cpu.brand:
            same = _norm_brand(offline_cpu.brand) == _norm_brand(runtime_cpu.brand)
        if same:
            chosen = runtime_cpu
            chosen.notes.append("running on the source machine (CPU name matches the installation's)")
        else:
            offline_cpu.notes.append(f"running CPU ({runtime_cpu.brand}) isn't the installation's CPU; using offline inference")
    facts["cpu"] = asdict(chosen)
    facts["cpu"]["recorded_names"] = cpu_names

    # --- disk / volume ---
    facts["disk"] = _disk_facts(device_path, facts)
    reclaim = 0
    for f in ("pagefile.sys", "hiberfil.sys", "swapfile.sys"):
        if view.isfile(f):
            try:
                reclaim += view.size(f)
            except OSError:
                pass
    facts["volume"] = {"free_bytes": view.free_bytes(), "reclaimable_bytes": reclaim}
    fw = get(system.key(cs + "\\Control"), "PEFirmwareType")
    facts["firmware_type"] = fw if fw in (1, 2) else None
    facts["boot"] = _boot_facts(view, system_partition)
    facts["storage_controllers"] = _storage_controllers(system, cs, view, software)
    facts["hives"] = hs.status
    return facts


def _norm_brand(s: str) -> str:
    return re.sub(r"\s+", " ", s.replace("_", " ")).strip().lower()


def _is_insider(software: Hive, os_f: dict) -> bool:
    lab = (os_f.get("BuildLabEx") or "") + " " + (os_f.get("BuildBranch") or "")
    if re.search(r"prerelease|rs_onecore|_dev|fe_release_svc_prod|ni_release|co_release|zn_release", lab, re.I):
        return True
    if os_f.get("build") and os_f["build"] not in SUPPORTED_BUILDS and os_f["build"] > 19045:
        return True
    sel = software.key("Microsoft\\WindowsSelfHost\\Applicability")
    if sel is not None and (get(sel, "BranchName") or get(sel, "EnablePreviewBuilds")):
        return True
    return False


def _domain_joined(security: Optional[Hive]) -> Optional[bool]:
    if security is None:
        return None
    k = security.key("Policy\\PolPrDmS")
    if k is None:
        return False
    v = k.value("")
    # Workgroup machines have an empty/absent SID here; joined machines a domain SID (S-1-5-21-...).
    return bool(v and len(v.data) >= 12 + 8)


def _disk_facts(device_path: Optional[str], facts: dict) -> dict:
    if not device_path:
        return {"inspected": False}
    out: dict = {"inspected": True, "device": device_path}
    try:
        with open(device_path, "rb") as f:
            lay = diskmod.read_layout(f)
            out["style"] = lay.style
            out["signature"] = f"{lay.signature:08x}" if lay.signature is not None else None
            out["problems"] = lay.problems
            parts = []
            for p in lay.partitions:
                d = {"index": p.index, "start_lba": p.start_lba, "sectors": p.sectors, "type": f"0x{p.type_id:02x}",
                     "type_name": p.type_name, "active": p.active, "fs": p.fs}
                if p.fs == "ntfs" and p.ntfs:
                    fl = diskmod.ntfs_volume_flags(f, p.offset, p.ntfs)
                    d["ntfs_dirty"] = None if fl is None else bool(fl & diskmod.VOLUME_IS_DIRTY)
                    d["ntfs_serial"] = f"{p.ntfs.serial:016x}"
                parts.append(d)
            out["partitions"] = parts
    except OSError as e:
        out["error"] = str(e)
    return out


BCD_OSLOADER = 0x10200003
BCD_RESUME = 0x10200004


def _boot_facts(view: SourceView, sysview: Optional[SourceView]) -> dict:
    out: dict = {}
    for v, where in ((sysview, "system_partition"), (view, "os_volume")):
        if v is None:
            continue
        if v.isfile("Boot\\BCD"):
            out["bcd_location"] = where
            try:
                h = Hive(v.read("Boot\\BCD"), allow_dirty=True)
                out["bcd"] = parse_bcd(h)
            except HiveError as e:
                out["bcd_error"] = str(e)
            out["bootmgr_present"] = v.isfile("bootmgr")
            break
    ra = view.real("Windows\\System32\\Recovery\\ReAgent.xml")
    if ra:
        txt = open(ra, "rb").read().decode("utf-8", "replace")
        m = re.search(r'<WinreBCD id="([^"]*)"', txt)
        e = re.search(r'<WinreLocation path="([^"]*)" id="([^"]*)" offset="([^"]*)"', txt)
        en = re.search(r'<InstallState state="(\d+)"', txt)
        out["winre"] = {"bcd_id": m.group(1) if m else None, "location": e.group(1) if e else None,
                        "partition_offset": e.group(3) if e else None, "install_state": en.group(1) if en else None}
    return out


def parse_bcd(h: Hive) -> dict:
    objs = h.key("Objects")
    entries = []
    for o in (objs.subkeys() if objs else []):
        t = get(o.subkey("Description"), "Type")
        els = o.subkey("Elements")
        def el(code: str):
            k = els.subkey(code) if els else None
            return as_python(k.value("Element")) if k is not None and k.value("Element") is not None else None
        winpe = el("26000022")
        entries.append({"id": o.name, "type": t, "description": el("12000004"), "path": el("12000002"),
                        "systemroot": el("22000002"), "winpe": bool(winpe and (winpe[0] if isinstance(winpe, bytes) else winpe))})
    loaders = [e for e in entries if e["type"] == BCD_OSLOADER]
    return {"entries": len(entries),
            "os_loaders": [{k: e[k] for k in ("id", "description", "path", "systemroot", "winpe")} for e in loaders]}


STORAGE_CLASSES = {"{4d36e97b-e325-11ce-bfc1-08002be10318}": "SCSIAdapter", "{4d36e96a-e325-11ce-bfc1-08002be10318}": "HDC"}


def _storage_controllers(system: Hive, cs: str, view: Optional[SourceView] = None, software: Optional[Hive] = None) -> list[dict]:
    from x2x.core import peinfo
    from x2x.core.paths import normalize, to_volume_rel
    sysroot = get(software.key("Microsoft\\Windows NT\\CurrentVersion"), "SystemRoot") if software else None
    sysroot = sysroot or "C:\\Windows"

    def driver_company(s) -> Optional[str]:
        if view is None or s is None:
            return None
        from x2x.core.paths import WinEnv
        env = WinEnv.defaults_x86(sysroot)
        img = get(s, "ImagePath") or f"System32\\drivers\\{s.name}.sys"
        rel = to_volume_rel(normalize(img, env, relative_to=sysroot), sysroot[:2])
        real = view.real(rel) if rel else None
        if not real:
            return None
        try:
            with open(real, "rb") as f:
                return peinfo.version_strings(f.read(16 << 20)).get("CompanyName", "")
        except OSError:
            return None
    out = []
    enum = system.key(cs + "\\Enum")
    svcs = system.key(cs + "\\Services")
    if enum is None:
        return out
    for bus in enum.subkeys():
        if bus.name.upper() not in ("PCI", "ACPI", "ROOT", "PCIIDE", "SCSI"):
            continue
        for dev in bus.subkeys():
            for inst in dev.subkeys():
                cg = (get(inst, "ClassGUID") or "").lower()
                if cg not in STORAGE_CLASSES:
                    continue
                svc = get(inst, "Service")
                s = svcs.subkey(svc) if (svcs and svc) else None
                company = driver_company(s)
                desc = get(inst, "DeviceDesc") or ""
                if desc.startswith("@") and ";" in desc:
                    desc = desc.rsplit(";", 1)[1]
                out.append({
                    "instance": f"{bus.name}\\{dev.name}\\{inst.name}", "class": STORAGE_CLASSES[cg],
                    "description": desc, "service": svc,
                    "service_start": get(s, "Start"), "hardware_ids": get(inst, "HardwareID") or [],
                    "compatible_ids": get(inst, "CompatibleIDs") or [],
                    "driver_company": company, "driver_microsoft": None if company is None else company.lower().startswith("microsoft"),
                })
    return out
