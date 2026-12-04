"""Go/no-go checks: the supported matrix and the hard blockers (DESIGN.md §5).

`run_checks(facts, ...)` returns a list of check dicts:
    {"id", "status": pass|fail|warn|unknown|skip|info, "reason_code"?, "message", "details"?}
"""
from __future__ import annotations

from typing import Optional

from x2x.assess import cpu as cpumod
from x2x.assess.reasons import CHECK_REASONS
from x2x.core.wiminfo import WimImage, comparable_build

MAIN_EDITIONS = {"Core", "CoreN", "CoreSingleLanguage", "CoreCountrySpecific", "Professional", "ProfessionalN",
                 "ProfessionalEducation", "ProfessionalEducationN", "ProfessionalWorkstation", "ProfessionalWorkstationN",
                 "Enterprise", "EnterpriseN", "Education", "EducationN"}
LTSC_EDITIONS = {"EnterpriseS", "EnterpriseSN", "IoTEnterpriseS"}
LTSC_BUILDS = {14393: "LTSB 2016", 17763: "LTSC 2019", 19044: "LTSC 2021"}
MAIN_BUILD = 19045
GIB = 1 << 30
REQUIRED_FREE_DEFAULT = 20 * GIB

# Boot storage miniports that ship inbox in Windows 10 x64 (provisional: verified against
# the oracle image in TR-002; the plan stage checks the actual target image's INFs).
INBOX_STORAGE_X64 = {
    "atapi", "pciide", "intelide", "msahci", "storahci", "stornvme", "iastorv", "iastorav", "iastoravc", "amdsata", "amdsbs",
    "amdxata", "arcsas", "adp80xx", "hpsamd", "itsas35i", "lsi_sas", "lsi_sas2i", "lsi_sas3i", "lsi_sss", "megasas",
    "megasas2i", "megasas35i", "megasr", "mvumis", "nvraid", "nvstor", "percsas2i", "percsas3i", "sisraid2", "sisraid4",
    "smartsamd", "stexstor", "vstxraid", "vsmraid", "3ware", "storvsc", "iscsiprt", "sdstor", "uaspstor", "usbstor",
    "storufs", "vhdmp", "spaceport", "ql2300i", "ql40xx2i", "qefcoe", "cht4iscsi", "bxfcoe", "bxois", "elxfcoe", "elxstor",
    "sbp2port", "acpi", "pci", "vmbus",
}


def _c(cid: str, status: str, message: str, reason: Optional[str] = None, **details) -> dict:
    d = {"id": cid, "status": status, "message": message}
    if reason:
        assert reason in CHECK_REASONS, reason
        d["reason_code"] = reason
    if details:
        d["details"] = details
    return d


def run_checks(facts: dict, *, live: bool = False, target: Optional[WimImage] = None,
               drivers_supplied: Optional[list[str]] = None, required_free: Optional[int] = None) -> list[dict]:
    out: list[dict] = []
    if not facts.get("windows_found"):
        return [_c("scope.windows", "fail", CHECK_REASONS["scope.no_windows"], "scope.no_windows")]
    hives = facts.get("hives", {})
    bad = {n: s for n, s in hives.items() if s.get("state") in ("missing", "unreadable") and n in ("SYSTEM", "SOFTWARE", "SAM", "SECURITY")}
    if bad:
        out.append(_c("scope.hives", "fail", CHECK_REASONS["scope.dirty_hive"] + " (" + ", ".join(f"{n}: {s['state']}" for n, s in sorted(bad.items())) + ")",
                      "scope.dirty_hive", hives={n: s.get("error", s["state"]) for n, s in bad.items()}))
        if "SYSTEM" in bad or "SOFTWARE" in bad:
            return out
    else:
        replayed = sorted(n for n, s in hives.items() if s.get("state") == "replayed")
        out.append(_c("scope.hives", "pass", "Registry hives are readable" +
                      (f"; replayed transaction logs in memory for {', '.join(replayed)}" if replayed else "")))
    os_f = facts.get("os", {})
    out += _check_os(os_f)
    ident = facts.get("identity", {})
    if ident.get("domain_joined"):
        out.append(_c("scope.domain", "warn", CHECK_REASONS["scope.domain_joined"], "scope.domain_joined"))
    else:
        out.append(_c("scope.domain", "pass", "Not domain-joined" if ident.get("domain_joined") is False else "Domain membership unknown"))
    out += _check_state(facts)
    out += _check_disk(facts, os_f)
    out += _check_cpu(facts)
    out += _check_storage(facts, drivers_supplied or [])
    out += _check_space(facts, target, required_free)
    out += _check_target(os_f, target)
    return out


def _check_os(os_f: dict) -> list[dict]:
    out = []
    arch = (os_f.get("arch") or "").lower()
    if arch == "x86" and not os_f.get("has_syswow64"):
        out.append(_c("scope.arch", "pass", "32-bit (x86) Windows"))
    else:
        out.append(_c("scope.arch", "fail", CHECK_REASONS["scope.source_arch"] + f" (PROCESSOR_ARCHITECTURE={arch or '?'})",
                      "scope.source_arch"))
    if os_f.get("insider"):
        out.append(_c("scope.insider", "fail", CHECK_REASONS["scope.insider"], "scope.insider"))
    build, ed = os_f.get("build") or 0, os_f.get("EditionID") or ""
    disp = f"{os_f.get('ProductName') or 'Windows'} {os_f.get('DisplayVersion') or os_f.get('ReleaseId') or ''} build {build}.{os_f.get('UBR') or 0}".replace("  ", " ")
    if (os_f.get("InstallationType") or "").lower().startswith("server") or "server" in (os_f.get("ProductName") or "").lower():
        out.append(_c("scope.version", "fail", f"{disp}: Windows Server isn't a supported source (Windows 10 client editions only)",
                      "scope.source_version"))
    elif build < 10240:
        out.append(_c("scope.version", "fail", f"{disp}: Windows 7/8/8.1 sources aren't supported", "scope.source_version"))
    elif build >= 22000:
        out.append(_c("scope.version", "fail", f"{disp}: Windows 11 isn't a supported source", "scope.source_version"))
    elif ed in LTSC_EDITIONS:
        if build in LTSC_BUILDS:
            out.append(_c("scope.version", "warn", f"{disp} ({LTSC_BUILDS[build]}): LTSB/LTSC sources are supported in phase 2 "
                                                     "(less tested than 22H2)"))
        else:
            out.append(_c("scope.version", "fail", f"{disp}: not a supported LTSB/LTSC build", "scope.source_version"))
    elif ed in MAIN_EDITIONS:
        if build == MAIN_BUILD:
            out.append(_c("scope.version", "pass", disp))
        else:
            out.append(_c("scope.version", "fail", f"{disp}: update to Windows 10 22H2 (19045) first", "scope.source_version"))
    else:
        out.append(_c("scope.version", "fail", f"{disp}: edition '{ed or '?'}' " + CHECK_REASONS["scope.edition"][len("This edition "):],
                      "scope.edition"))
    return out


def _check_state(facts: dict) -> list[dict]:
    out = []
    pend = facts.get("pending") or []
    out.append(_c("state.pending", "fail", CHECK_REASONS["scope.pending_reboot"] + f" ({', '.join(pend)})", "scope.pending_reboot")
               if pend else _c("state.pending", "pass", "No pending reboot operations"))
    pw = facts.get("power", {})
    hib = pw.get("hiberfil")
    if hib == "hibernated":
        out.append(_c("state.hibernation", "fail", CHECK_REASONS["scope.hibernated"], "scope.hibernated"))
    elif pw.get("hiberboot_enabled") == 1:
        out.append(_c("state.hibernation", "warn", "Fast Startup is on: shut down with 'shutdown /s /t 0' before converting "
                                                   "(x2x re-checks before writing)"))
    else:
        out.append(_c("state.hibernation", "pass", "Not hibernated" + (" (no hiberfil.sys)" if hib is None else "")))
    return out


def _check_disk(facts: dict, os_f: dict) -> list[dict]:
    out = []
    d = facts.get("disk", {})
    boot = facts.get("boot", {})
    fwtype = facts.get("firmware_type")            # 1 BIOS, 2 UEFI (PEFirmwareType), or live GetFirmwareType
    x86 = (os_f.get("arch") or "").lower() == "x86"
    if not d.get("inspected"):
        out.append(_c("disk.layout", "skip", "Disk not inspected: pass --device (raw disk or image) to check partitioning, "
                                             "BitLocker and the NTFS dirty bit"))
    elif d.get("error"):
        out.append(_c("disk.layout", "unknown", f"Couldn't read the disk: {d['error']}"))
    else:
        style = d.get("style")
        parts = d.get("partitions", [])
        if style == "gpt":
            out.append(_c("disk.layout", "fail", CHECK_REASONS["scope.gpt"], "scope.gpt"))
        elif any(p.get("type") == "0x42" for p in parts):
            out.append(_c("disk.layout", "fail", CHECK_REASONS["scope.dynamic_disk"], "scope.dynamic_disk"))
        else:
            out.append(_c("disk.layout", "pass", f"MBR disk, {len(parts)} partition(s)" if style == "mbr" else "Single volume image"))
        if any(p.get("fs") == "bitlocker" for p in parts):
            out.append(_c("disk.bitlocker", "fail", CHECK_REASONS["scope.bitlocker"], "scope.bitlocker"))
        else:
            out.append(_c("disk.bitlocker", "pass", "No BitLocker volumes"))
        dirty = [p["index"] for p in parts if p.get("ntfs_dirty")]
        if dirty:
            out.append(_c("disk.dirty", "fail", CHECK_REASONS["scope.dirty_volume"] + f" (partition {', '.join(map(str, dirty))})",
                          "scope.dirty_volume"))
        else:
            out.append(_c("disk.dirty", "pass", "NTFS volumes clean"))
        linux = [p["index"] for p in parts if p.get("type") in ("0x83", "0x82")]
        if linux:
            out.append(_c("disk.multiboot", "fail", CHECK_REASONS["scope.multiboot"] + f" (Linux partitions: {linux})", "scope.multiboot"))
    loaders = [ldr for ldr in (boot.get("bcd") or {}).get("os_loaders", []) if not ldr.get("winpe")]
    if boot.get("bcd") is None:
        out.append(_c("boot.bcd", "skip" if not boot.get("bcd_error") else "unknown",
                      "BCD not found on the OS volume; pass --system-partition (the 'System Reserved' mount) to check it"
                      if not boot.get("bcd_error") else f"BCD unreadable: {boot['bcd_error']}"))
    elif len(loaders) > 1:
        out.append(_c("boot.multiboot", "fail", CHECK_REASONS["scope.multiboot"] + f" ({len(loaders)} Windows boot entries)",
                      "scope.multiboot", entries=[ldr.get("description") for ldr in loaders]))
    else:
        out.append(_c("boot.multiboot", "pass", "One Windows boot entry"))
    if fwtype == 2 or d.get("style") == "gpt":
        if x86:
            out.append(_c("firmware.type", "fail", CHECK_REASONS["firmware.uefi_ia32"], "firmware.uefi_ia32"))
        else:
            out.append(_c("firmware.type", "fail", CHECK_REASONS["scope.gpt"], "scope.gpt"))
    elif fwtype == 1:
        out.append(_c("firmware.type", "pass", "Legacy BIOS boot"))
    elif d.get("style") == "mbr":
        out.append(_c("firmware.type", "pass", "Legacy BIOS boot (inferred from the MBR disk)"))
    else:
        out.append(_c("firmware.type", "unknown", "Firmware type unknown: run 'x2x assess --live' on the machine or pass --device"))
    return out


def _check_cpu(facts: dict) -> list[dict]:
    c = facts.get("cpu") or {}
    f = cpumod.CpuFacts(c.get("source", "unknown"), vendor=c.get("vendor"), brand=c.get("brand"), flags=dict(c.get("flags") or {}))
    out = []
    for cid, v in cpumod.evaluate(f):
        msg = v.message + (f" [{f.source}: {f.brand}]" if f.brand else f" [{f.source}]")
        out.append(_c(cid, v.status, msg, v.reason_code))
    return out


def _check_storage(facts: dict, drivers: list[str]) -> list[dict]:
    ctrls = facts.get("storage_controllers") or []
    if not ctrls:
        return [_c("storage.boot_driver", "unknown", "No storage controllers recorded in the registry")]
    boot = [c for c in ctrls if c.get("service_start") in (0, None)]   # None: service key missing -> can't be inbox
    if not boot:
        return [_c("storage.boot_driver", "unknown", "No boot-start storage controller found in the registry")]
    notinbox = [c for c in boot if not _inbox(c)]
    inbox = [c for c in boot if _inbox(c)]
    if not notinbox:
        return [_c("storage.boot_driver", "pass", "Boot storage controller(s) have inbox x64 drivers: " +
                   ", ".join(sorted({c.get("service") or "?" for c in boot})))]
    names = ", ".join(f"{c.get('description') or c['instance']} ({c.get('service')})" for c in notinbox)
    if drivers:
        return [_c("storage.boot_driver", "warn", f"Third-party boot storage driver(s): {names}; x64 driver supplied ({len(drivers)} file(s)); "
                                                  "matched at plan time")]
    if inbox:
        return [_c("storage.boot_driver", "warn", f"Third-party storage controller(s): {names}. If the Windows disk is on one of these, "
                                                  "supply an x64 driver with --driver (also: " + ", ".join(sorted({c.get('service') or '?' for c in inbox})) +
                   " are inbox)")]
    return [_c("storage.boot_driver", "fail", CHECK_REASONS["storage.no_inbox_x64_driver"] + f" ({names})", "storage.no_inbox_x64_driver")]


def _inbox(c: dict) -> bool:
    if c.get("driver_microsoft") is True:
        return True
    return (c.get("service") or "").lower() in INBOX_STORAGE_X64


def _check_space(facts: dict, target: Optional[WimImage], required: Optional[int]) -> list[dict]:
    free = (facts.get("volume") or {}).get("free_bytes")
    reclaim = (facts.get("volume") or {}).get("reclaimable_bytes") or 0
    if required is None:
        required = int(target.total_bytes * 1.1) + 2 * GIB if target and target.total_bytes else REQUIRED_FREE_DEFAULT
    if free is None:
        return [_c("volume.free_space", "unknown", "Free space unknown")]
    avail = free + reclaim
    msg = f"{avail / GIB:.1f} GiB available ({free / GIB:.1f} free + {reclaim / GIB:.1f} in pagefile/hiberfil/swapfile), {required / GIB:.1f} GiB needed"
    if avail < required:
        return [_c("volume.free_space", "fail", CHECK_REASONS["scope.free_space"] + " " + msg, "scope.free_space")]
    return [_c("volume.free_space", "pass", msg)]


def _check_target(os_f: dict, target: Optional[WimImage]) -> list[dict]:
    if target is None:
        return [_c("target.image", "skip", "No target image given: checked at plan time (--image install.wim --index N)")]
    out = []
    if target.arch != "amd64":
        out.append(_c("target.arch", "fail", f"Target image is {target.arch}, not x64 (amd64)", "scope.source_arch"))
    else:
        out.append(_c("target.arch", "pass", "Target image is x64"))
    src = comparable_build(os_f.get("build"), os_f.get("UBR"))
    tgt = comparable_build(target.build, target.spbuild)
    if tgt[0] < src[0] or (tgt[0] == src[0] and tgt[1] < src[1]):
        out.append(_c("target.build", "fail", CHECK_REASONS["scope.target_build_older"] +
                      f" (image {target.build}.{target.spbuild}, installed {os_f.get('build')}.{os_f.get('UBR')})", "scope.target_build_older"))
    else:
        out.append(_c("target.build", "pass", f"Target build {target.build}.{target.spbuild} >= installed {os_f.get('build')}.{os_f.get('UBR')}"))
    if (target.edition or "").lower() != (os_f.get("EditionID") or "").lower():
        out.append(_c("target.edition", "fail", CHECK_REASONS["scope.edition_mismatch"] +
                      f" (image {target.edition}, installed {os_f.get('EditionID')})", "scope.edition_mismatch"))
    else:
        out.append(_c("target.edition", "pass", f"Same edition ({target.edition})"))
    return out


def verdict(checks: list[dict]) -> str:
    st = {c["status"] for c in checks}
    if "fail" in st:
        return "blocked"
    if "unknown" in st:
        return "needs_live_check"
    if "warn" in st:
        return "ok_with_warnings"
    return "ok"
