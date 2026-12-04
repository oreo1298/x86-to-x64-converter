"""Inventory of what is installed on the source, and what happens to each thing on x64.

Input: the `facts` from collect.collect_offline (its source view and open hives).
Output: a list of item dicts (schema: assessment-v1 `items[]`), sorted by id.

Everything is read-only and works on the offline volume. "Third-party" means the
file's version resource doesn't name Microsoft as the company. At plan time the
x64 image's own file list replaces that heuristic (DESIGN.md §6).
"""
from __future__ import annotations

import os
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import Iterable, Optional

from x2x.assess.reasons import ITEM_REASONS
from x2x.core import exefmt, peinfo
from x2x.core.paths import WinEnv, basename, normalize, split_command, to_volume_rel, under
from x2x.core.srcview import SourceView
from x2x.hive.regf import Hive, Key
from x2x.hive.values import as_python, get

SERVICE_KERNEL = 0x1
SERVICE_FS = 0x2
SERVICE_RECOGNIZER = 0x8
SERVICE_WIN32_OWN = 0x10
SERVICE_WIN32_SHARE = 0x20

START_NAMES = {0: "boot", 1: "system", 2: "auto", 3: "demand", 4: "disabled"}

INBOX_LSA_PACKAGES = {"", "msv1_0", "scecli", "rassfm", "kerberos", "schannel", "wdigest", "tspkg", "pku2u", "cloudap",
                      "negoexts", "livessp", "wsauth", "msoidssp"}
MS_SXS_TOKENS = {"31bf3856ad364e35", "6595b64144ccf1df", "b03f5f7f11d50a3a", "b77a5c561934e089", "1fc8b3b9a1e18e3b"}
VC_RUNTIME_SXS = re.compile(r"^microsoft\.vc[89]0\.", re.I)
UWP_FRAMEWORK = re.compile(r"^(Microsoft\.VCLibs|Microsoft\.NET\.Native|Microsoft\.UI\.Xaml|Microsoft\.Services\.Store\.Engagement|"
                           r"Microsoft\.Advertising\.Xaml|Microsoft\.WinJS)", re.I)
SKIP_TOP = {"windows", "program files", "programdata", "users", "$recycle.bin", "system volume information", "recovery", "boot",
            "perflogs", "$windows.~bt", "$windows.~ws", "$x2x", "config.msi", "msocache", "documents and settings", "$winreagent",
            "$sysreset", "onedrivetemp", "intel", "amd", "nvidia", "drivers"}
DEFAULT_ENV = {"comspec", "driverdata", "number_of_processors", "os", "path", "pathext", "processor_architecture",
               "processor_identifier", "processor_level", "processor_revision", "psmodulepath", "temp", "tmp", "username",
               "windir", "onedrive", "onedriveconsumer", "onedrivecommercial"}
SECURITY_GROUPS = ("fsfilter anti-virus", "fsfilter activity monitor", "fsfilter security enhancer", "fsfilter content screener")


@dataclass
class FileFacts:
    rel: Optional[str]
    exists: bool
    company: str = ""
    product: str = ""
    version: str = ""
    description: str = ""
    kind: Optional[str] = None
    machine: Optional[str] = None

    @property
    def microsoft(self) -> bool:
        return self.company.lower().startswith("microsoft")


@dataclass
class Item:
    id: str
    kind: str
    name: str
    reason_code: str
    outcome: str = ""
    detail: str = ""
    publisher: str = ""
    version: str = ""
    path: str = ""
    evidence: list[str] = field(default_factory=list)
    related: list[str] = field(default_factory=list)
    files: list[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        cat, reason, alts = ITEM_REASONS[self.reason_code]
        d = {"id": self.id, "kind": self.kind, "name": self.name, "reason_code": self.reason_code,
             "outcome": self.outcome or cat, "reason": reason, "alternatives": list(alts)}
        for k in ("detail", "publisher", "version", "path"):
            v = getattr(self, k)
            if v:
                d[k] = v
        for k in ("evidence", "related", "files"):
            v = getattr(self, k)
            if v:
                d[k] = sorted(set(v), key=str.lower)
        return d


def pack_guid(guid: str) -> str:
    """{12345678-ABCD-EF01-2345-6789ABCDEF01} -> MSI 'packed' form used under Installer\\UserData."""
    g = guid.strip("{}").replace("-", "").upper()
    if len(g) != 32:
        return ""
    out = g[0:8][::-1] + g[8:12][::-1] + g[12:16][::-1]
    for i in range(16, 32, 2):
        out += g[i + 1] + g[i]
    return out


class Inventory:
    def __init__(self, facts: dict, *, scan_16bit: bool = True, max_scan_files: int = 300_000):
        self.facts = facts
        self.view: SourceView = facts["_view"]
        hs = facts["_hiveset"]
        self.system: Hive = hs.open("Windows\\System32\\config\\SYSTEM", "SYSTEM")
        self.software: Hive = hs.open("Windows\\System32\\config\\SOFTWARE", "SOFTWARE")
        self.hs = hs
        self.cs = facts["control_set"]
        self.env = build_env(self.system, self.software, self.cs)
        self.drive = self.env.system_drive
        self.scan_16bit = scan_16bit
        self.max_scan_files = max_scan_files
        self.items: dict[str, Item] = {}
        self.notes: list[str] = []
        self._ff: dict[str, FileFacts] = {}
        self.users = self._profiles()

    # -- helpers ------------------------------------------------------------
    def ccs(self, path: str) -> Optional[Key]:
        return self.system.key(self.cs + "\\" + path)

    def sw(self, path: str) -> Optional[Key]:
        return self.software.key(path)

    def file(self, abs_path: Optional[str]) -> FileFacts:
        rel = to_volume_rel(abs_path, self.drive) if abs_path else None
        if rel is None:
            return FileFacts(None, False)
        k = rel.lower()
        if k in self._ff:
            return self._ff[k]
        real = self.view.real(rel)
        if real is None or not os.path.isfile(real):
            ff = FileFacts(rel, False)
        else:
            try:
                with open(real, "rb") as f:
                    data = f.read(16 << 20)
                vs = peinfo.version_strings(data)
                ei = exefmt.classify(data[:exefmt.HEADER_BYTES], real, data)
                ff = FileFacts(rel, True, vs.get("CompanyName", "").strip(), vs.get("ProductName", "").strip(),
                               vs.get("FileVersion", "").strip(), vs.get("FileDescription", "").strip(), ei.kind, ei.machine)
            except OSError:
                ff = FileFacts(rel, True)
        self._ff[k] = ff
        return ff

    def is_file(self, abs_path: str) -> bool:
        rel = to_volume_rel(normalize(abs_path, self.env) or "", self.drive)
        return bool(rel) and self.view.isfile(rel)

    def resolve_cmd(self, cmd: str, env: Optional[WinEnv] = None) -> Optional[str]:
        env = env or self.env
        exe, _ = split_command(env.expand(cmd), lambda c: self.is_file(c))
        return normalize(exe, env, relative_to=(env.get("SystemRoot") or "C:\\Windows") + "\\System32")

    def add(self, it: Item) -> Item:
        it.id = it.id.lower()                      # ids are stable, case-insensitive keys
        cur = self.items.get(it.id)
        if cur is None:
            self.items[it.id] = it
            return it
        cur.evidence.extend(it.evidence)
        return cur

    def _profiles(self) -> list[dict]:
        out = []
        pl = self.sw("Microsoft\\Windows NT\\CurrentVersion\\ProfileList")
        for k in (pl.subkeys() if pl else []):
            if not k.name.startswith("S-1-5-21-") and k.name not in ("S-1-5-18", "S-1-5-19", "S-1-5-20"):
                continue
            path = self.env.expand(get(k, "ProfileImagePath") or "")
            out.append({"sid": k.name, "profile": path, "rel": to_volume_rel(path, self.drive)})
        return out

    def user_hive(self, u: dict, which: str = "NTUSER.DAT") -> Optional[Hive]:
        if not u.get("rel"):
            return None
        rel = u["rel"] + ("\\NTUSER.DAT" if which == "NTUSER.DAT" else "\\AppData\\Local\\Microsoft\\Windows\\UsrClass.dat")
        if not self.view.isfile(rel):
            return None
        return self.hs.open(rel, f"{which}:{u['sid']}")

    # -- run ------------------------------------------------------------------
    def run(self) -> list[dict]:
        self.services_and_drivers()
        self.security_products()
        self.applications()
        self.inproc_plugins()
        self.printing()
        self.lsa_and_winsock()
        self.tasks()
        self.run_entries()
        self.odbc()
        self.environment()
        self.uwp()
        self.network()
        self.sxs()
        if self.scan_16bit:
            self.programs_16bit()
        self.link_to_apps()
        return [self.items[k].as_dict() for k in sorted(self.items, key=str.lower)]

    # -- services and drivers ------------------------------------------------
    def services_and_drivers(self) -> None:
        svcs = self.ccs("Services")
        sysroot = self.env.get("SystemRoot") or "C:\\Windows"
        for s in (svcs.subkeys() if svcs else []):
            typ = get(s, "Type")
            if not isinstance(typ, int):
                continue
            start = get(s, "Start")
            image = get(s, "ImagePath")
            ev = [f"HKLM\\SYSTEM\\{self.cs}\\Services\\{s.name}"]
            disp = get(s, "DisplayName") or s.name
            if disp.startswith("@"):
                disp = s.name
            if typ & (SERVICE_KERNEL | SERVICE_FS | SERVICE_RECOGNIZER):
                path = normalize(image, self.env, relative_to=sysroot) if image else \
                    normalize(f"System32\\drivers\\{s.name}.sys", self.env, relative_to=sysroot)
                ff = self.file(path)
                if not ff.exists or ff.microsoft:
                    continue
                group = get(s, "Group") or ""
                it = Item(f"driver:{s.name.lower()}", "driver", disp, "driver.kernel_x86", publisher=ff.company,
                          version=ff.version, path=path or "", evidence=ev,
                          detail=f"start={START_NAMES.get(start, start)}" + (f", group={group}" if group else "") +
                                 (", disabled: won't matter unless re-enabled" if start == 4 else ""))
                if start == 4:
                    it.outcome = "info"
                self.add(it)
            elif typ & (SERVICE_WIN32_OWN | SERVICE_WIN32_SHARE):
                if not image:
                    continue
                exe = self.resolve_cmd(image)
                if exe and basename(exe).lower() == "svchost.exe":
                    dll = get(s.subkey("Parameters"), "ServiceDll") or get(s, "ServiceDll")
                    if not dll:
                        continue
                    dpath = normalize(dll, self.env)
                    ff = self.file(dpath)
                    if not ff.exists or ff.microsoft:
                        continue
                    self.add(Item(f"service:{s.name.lower()}", "service", disp, "service.svchost_dll", publisher=ff.company,
                                  version=ff.version, path=dpath or "", evidence=ev,
                                  detail=f"start={START_NAMES.get(start, start)}"))
                    continue
                ff = self.file(exe)
                if not ff.exists or ff.microsoft:
                    continue
                self.add(Item(f"service:{s.name.lower()}", "service", disp, "service.win32", publisher=ff.company,
                              version=ff.version, path=exe or "", evidence=ev, detail=f"start={START_NAMES.get(start, start)}"))

    def security_products(self) -> None:
        for kind in ("Av", "Fw", "As"):
            k = self.sw(f"Microsoft\\Security Center\\Provider\\{kind}")
            for p in (k.subkeys() if k else []):
                name = get(p, "DISPLAYNAME") or p.name
                if "windows defender" in name.lower() or "microsoft defender" in name.lower():
                    continue
                self.add(Item(f"security:{name.lower()}", "application", name, "app.security_product",
                              evidence=[f"HKLM\\SOFTWARE\\Microsoft\\Security Center\\Provider\\{kind}\\{p.name}"],
                              path=self.env.expand(get(p, "PRODUCTEXE") or "")))
        sc = [i for i in self.items.values() if i.id.startswith("security:")]
        for it in list(self.items.values()):
            if it.kind == "driver" and any(g in it.detail.lower() for g in SECURITY_GROUPS):
                if len(sc) == 1:            # the one registered security product owns this filter
                    sc[0].related.append(it.id)
                    it.related.append(sc[0].id)
                    continue
                self.add(Item(f"security:{(it.publisher or it.name).lower()}", "application", it.publisher or it.name,
                              "app.security_product", detail="has an anti-virus/activity-monitor filesystem filter driver",
                              related=[it.id], evidence=list(it.evidence)))

    # -- applications ---------------------------------------------------------
    def _uninstall_roots(self) -> Iterable[tuple[str, Optional[Key], Optional[dict]]]:
        yield "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall", \
            self.sw("Microsoft\\Windows\\CurrentVersion\\Uninstall"), None
        for u in self.users:
            if not u["sid"].startswith("S-1-5-21-"):
                continue
            h = self.user_hive(u)
            if h is not None:
                yield f"HKU\\{u['sid']}\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall", \
                    h.key("Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall"), u

    def applications(self) -> None:
        self.apps: list[tuple[Item, Optional[str]]] = []
        for where, root, user in self._uninstall_roots():
            for k in (root.subkeys() if root else []):
                name = get(k, "DisplayName")
                if not name or get(k, "SystemComponent") == 1 or get(k, "ParentKeyName"):
                    continue
                if (get(k, "ReleaseType") or "").lower() in ("update", "hotfix", "security update", "service pack"):
                    continue
                loc = get(k, "InstallLocation") or ""
                loc_abs = normalize(loc, self.env) if loc else None
                msi = get(k, "WindowsInstaller") == 1
                code = "app.win32"
                detail = ""
                if msi:
                    code = "app.msi"
                    lp = self._msi_local_package(k.name, user)
                    if lp is None or not self.is_file(lp):
                        code = "app.msi_no_cache"
                        detail = "cached package missing" if lp else "no Installer registration found for the product code"
                scope = "user " + user["sid"] if user else "machine"
                it = self.add(Item(f"app:{('hku:' + user['sid'] + ':') if user else ''}{k.name.lower()}", "application", name, code,
                                   publisher=get(k, "Publisher") or "", version=get(k, "DisplayVersion") or "",
                                   path=loc_abs or "", evidence=[f"{where}\\{k.name}"], detail=", ".join(x for x in (scope, detail) if x)))
                self.apps.append((it, loc_abs))

    def _msi_local_package(self, product_code: str, user: Optional[dict]) -> Optional[str]:
        packed = pack_guid(product_code)
        if not packed:
            return None
        sids = ["S-1-5-18"] + ([user["sid"]] if user else [])
        for sid in sids:
            ip = self.sw(f"Microsoft\\Windows\\CurrentVersion\\Installer\\UserData\\{sid}\\Products\\{packed}\\InstallProperties")
            lp = get(ip, "LocalPackage")
            if lp:
                return self.env.expand(lp)
        return None

    # -- in-process plugins -------------------------------------------------
    def clsid_dll(self, clsid: str) -> tuple[Optional[str], Optional[Key]]:
        k = self.sw(f"Classes\\CLSID\\{clsid}\\InprocServer32")
        v = get(k, "")
        if not v:
            return None, None
        return normalize(v, self.env, relative_to=(self.env.get("SystemRoot") or "C:\\Windows") + "\\System32"), k

    def _plugin(self, code: str, clsid: str, where: str, label: Optional[str] = None) -> None:
        clsid = clsid.strip()
        if not re.fullmatch(r"\{[0-9A-Fa-f-]{36}\}", clsid):
            return
        dll, _ = self.clsid_dll(clsid)
        ff = self.file(dll)
        if not ff.exists or ff.microsoft:
            return
        name = label or get(self.sw(f"Classes\\CLSID\\{clsid}"), "") or ff.description or basename(dll or clsid)
        self.add(Item(f"plugin:{code.split('.', 1)[1]}:{clsid.lower()}", "plugin", name, code, publisher=ff.company,
                      version=ff.version, path=dll or "", evidence=[where, f"HKLM\\SOFTWARE\\Classes\\CLSID\\{clsid}"]))

    def inproc_plugins(self) -> None:
        base = "HKLM\\SOFTWARE\\"
        appr = self.sw("Microsoft\\Windows\\CurrentVersion\\Shell Extensions\\Approved")
        for v in (appr.values() if appr else []):
            self._plugin("inproc.shell_extension", v.name, base + "Microsoft\\Windows\\CurrentVersion\\Shell Extensions\\Approved")
        for rel in ("Microsoft\\Windows\\CurrentVersion\\Explorer\\ShellIconOverlayIdentifiers",):
            k = self.sw(rel)
            for s in (k.subkeys() if k else []):
                self._plugin("inproc.shell_extension", get(s, "") or s.name, base + rel + "\\" + s.name)
        for cls in ("*", "AllFilesystemObjects", "Directory", "Directory\\Background", "Folder", "Drive", "lnkfile"):
            for kind in ("ContextMenuHandlers", "DragDropHandlers", "PropertySheetHandlers", "CopyHookHandlers", "ColumnHandlers"):
                rel = f"Classes\\{cls}\\shellex\\{kind}"
                k = self.sw(rel)
                for s in (k.subkeys() if k else []):
                    self._plugin("inproc.shell_extension", get(s, "") or s.name, base + rel + "\\" + s.name)
        ssodl = self.sw("Microsoft\\Windows\\CurrentVersion\\ShellServiceObjectDelayLoad")
        for v in (ssodl.values() if ssodl else []):
            self._plugin("inproc.shell_extension", as_python(v) if isinstance(as_python(v), str) else "",
                         base + "Microsoft\\Windows\\CurrentVersion\\ShellServiceObjectDelayLoad", v.name)
        for rel, code in (("Microsoft\\Windows\\CurrentVersion\\Authentication\\Credential Providers", "inproc.credential_provider"),
                          ("Microsoft\\Windows\\CurrentVersion\\Authentication\\Credential Provider Filters", "inproc.credential_provider"),
                          ("Microsoft\\Windows\\CurrentVersion\\Explorer\\Browser Helper Objects", "inproc.bho"),
                          ("Microsoft\\CTF\\TIP", "inproc.ime_tsf")):
            k = self.sw(rel)
            for s in (k.subkeys() if k else []):
                self._plugin(code, s.name, base + rel + "\\" + s.name)
        win = self.sw("Microsoft\\Windows NT\\CurrentVersion\\Windows")
        appinit = get(win, "AppInit_DLLs") or ""
        for dll in [d for d in re.split(r"[ ,]+", appinit) if d]:
            p = normalize(dll, self.env, relative_to=(self.env.get("SystemRoot") or "C:\\Windows") + "\\System32")
            ff = self.file(p)
            self.add(Item(f"plugin:appinit_dll:{basename(dll).lower()}", "plugin", basename(dll), "inproc.appinit_dll",
                          publisher=ff.company, path=p or dll, evidence=[base + "Microsoft\\Windows NT\\CurrentVersion\\Windows\\AppInit_DLLs"],
                          detail="LoadAppInit_DLLs=" + str(get(win, "LoadAppInit_DLLs"))))
        notify = self.sw("Microsoft\\Windows NT\\CurrentVersion\\Winlogon\\Notify")
        for s in (notify.subkeys() if notify else []):
            dll = get(s, "DLLName") or ""
            p = normalize(dll, self.env, relative_to=(self.env.get("SystemRoot") or "C:\\Windows") + "\\System32")
            ff = self.file(p)
            if ff.microsoft:
                continue
            self.add(Item(f"plugin:winlogon_notify:{s.name.lower()}", "plugin", s.name, "inproc.winlogon_notify",
                          publisher=ff.company, path=p or dll, evidence=[base + "Microsoft\\Windows NT\\CurrentVersion\\Winlogon\\Notify\\" + s.name]))

    def printing(self) -> None:
        sysroot = self.env.get("SystemRoot") or "C:\\Windows"
        mon = self.ccs("Control\\Print\\Monitors")
        for m in (mon.subkeys() if mon else []):
            dll = get(m, "Driver")
            if not dll:
                continue
            p = normalize(dll, self.env, relative_to=sysroot + "\\System32")
            ff = self.file(p)
            if not ff.exists or ff.microsoft:
                continue
            self.add(Item(f"plugin:print_monitor:{m.name.lower()}", "plugin", m.name, "inproc.print_monitor", publisher=ff.company,
                          path=p or "", evidence=[f"HKLM\\SYSTEM\\{self.cs}\\Control\\Print\\Monitors\\{m.name}"]))
        env_k = self.ccs("Control\\Print\\Environments\\Windows NT x86")
        drv_root = sysroot + "\\System32\\spool\\drivers\\w32x86"
        drivers = env_k.subkey("Drivers") if env_k else None
        thirdparty_drivers: set[str] = set()
        for ver in (drivers.subkeys() if drivers else []):
            vnum = re.sub(r"\D", "", ver.name) or "3"
            for d in ver.subkeys():
                f = get(d, "Driver") or ""
                p = normalize(f, self.env, relative_to=f"{drv_root}\\{vnum}")
                ff = self.file(p)
                if not ff.exists or ff.microsoft or d.name.lower().startswith("microsoft"):
                    continue
                thirdparty_drivers.add(d.name.lower())
                self.add(Item(f"plugin:print_driver:{d.name.lower()}", "plugin", d.name, "inproc.print_driver",
                              publisher=get(d, "Manufacturer") or ff.company, version=ff.version, path=p or "",
                              evidence=[f"HKLM\\SYSTEM\\{self.cs}\\Control\\Print\\Environments\\Windows NT x86\\Drivers\\{ver.name}\\{d.name}"]))
        pp = env_k.subkey("Print Processors") if env_k else None
        for d in (pp.subkeys() if pp else []):
            f = get(d, "Driver") or ""
            p = normalize(f, self.env, relative_to=sysroot + "\\System32\\spool\\prtprocs\\w32x86")
            ff = self.file(p)
            if not ff.exists or ff.microsoft:
                continue
            self.add(Item(f"plugin:print_processor:{d.name.lower()}", "plugin", d.name, "inproc.print_processor",
                          publisher=ff.company, path=p or "",
                          evidence=[f"HKLM\\SYSTEM\\{self.cs}\\Control\\Print\\Environments\\Windows NT x86\\Print Processors\\{d.name}"]))
        prn = self.ccs("Control\\Print\\Printers")
        for q in (prn.subkeys() if prn else []):
            drv = get(q, "Printer Driver") or ""
            if drv.lower() in ("microsoft xps document writer v4", "microsoft print to pdf", "microsoft shared fax driver",
                               "send to microsoft onenote 16 driver", "microsoft software printer driver"):
                continue
            it = Item(f"printer:{q.name.lower()}", "printer", q.name, "printer.queue", detail=f"driver: {drv}; port: {get(q, 'Port') or '?'}",
                      evidence=[f"HKLM\\SYSTEM\\{self.cs}\\Control\\Print\\Printers\\{q.name}"])
            if drv.lower() in thirdparty_drivers:
                it.related.append(f"plugin:print_driver:{drv.lower()}")
            self.add(it)

    def lsa_and_winsock(self) -> None:
        sysroot = self.env.get("SystemRoot") or "C:\\Windows"
        lsa = self.ccs("Control\\Lsa")
        osc = self.ccs("Control\\Lsa\\OSConfig")
        for k, vn in ((lsa, "Authentication Packages"), (lsa, "Notification Packages"), (lsa, "Security Packages"),
                      (osc, "Security Packages")):
            pkgs = get(k, vn) or []
            if isinstance(pkgs, str):
                pkgs = [pkgs]
            for p in pkgs:
                p = p.strip().strip('"')
                if p.lower() in INBOX_LSA_PACKAGES:
                    continue
                path = normalize(p if p.lower().endswith(".dll") else p + ".dll", self.env, relative_to=sysroot + "\\System32")
                ff = self.file(path)
                if ff.exists and ff.microsoft:
                    continue
                self.add(Item(f"plugin:lsa_package:{p.lower()}", "plugin", p, "inproc.lsa_package", publisher=ff.company,
                              path=path or "", evidence=[f"HKLM\\SYSTEM\\{self.cs}\\Control\\Lsa\\{vn}"],
                              detail="" if ff.exists else "DLL not found"))
        sm = self.ccs("Control\\Session Manager")
        boot_exec = get(sm, "BootExecute") or []
        for entry in ([boot_exec] if isinstance(boot_exec, str) else boot_exec):
            words = entry.split()
            if not words or [w.lower() for w in words[:2]] == ["autocheck", "autochk"]:
                continue
            prog = words[1] if words[0].lower() == "autocheck" and len(words) > 1 else words[0]
            path = normalize(prog if prog.lower().endswith(".exe") else prog + ".exe", self.env, relative_to=sysroot + "\\System32")
            ff = self.file(path)
            self.add(Item(f"plugin:boot_execute:{prog.lower()}", "plugin", prog, "native.boot_execute", publisher=ff.company,
                          path=path or "", evidence=[f"HKLM\\SYSTEM\\{self.cs}\\Control\\Session Manager\\BootExecute"],
                          detail=entry))
        acd = self.ccs("Control\\Session Manager\\AppCertDlls")
        for v in (acd.values() if acd else []):
            raw = as_python(v)
            if not v.name or not isinstance(raw, str):
                continue
            path = normalize(raw, self.env, relative_to=sysroot + "\\System32")
            ff = self.file(path)
            self.add(Item(f"plugin:appcert_dll:{v.name.lower()}", "plugin", v.name, "inproc.appcert_dll", publisher=ff.company,
                          path=path or "", evidence=[f"HKLM\\SYSTEM\\{self.cs}\\Control\\Session Manager\\AppCertDlls"]))
        for cat, field_ in (("Protocol_Catalog9", "PackedCatalogItem"), ("NameSpace_Catalog5", "LibraryPath")):
            root = self.ccs(f"Services\\WinSock2\\Parameters\\{cat}\\Catalog_Entries")
            for e in (root.subkeys() if root else []):
                v = e.value(field_)
                if v is None:
                    continue
                if field_ == "PackedCatalogItem":
                    raw = v.data[:260].split(b"\0", 1)[0].decode("mbcs" if os.name == "nt" else "latin-1", "replace")
                else:
                    raw = as_python(v) if isinstance(as_python(v), str) else ""
                p = normalize(raw, self.env, relative_to=sysroot + "\\System32")
                ff = self.file(p)
                if not ff.exists or ff.microsoft:
                    continue
                self.add(Item(f"plugin:winsock_lsp:{basename(raw).lower()}", "plugin", ff.description or basename(raw),
                              "inproc.winsock_lsp", publisher=ff.company, path=p or raw,
                              evidence=[f"HKLM\\SYSTEM\\{self.cs}\\Services\\WinSock2\\Parameters\\{cat}"]))

    # -- tasks, run keys, odbc, environment ---------------------------------
    def tasks(self) -> None:
        root = "Windows\\System32\\Tasks"
        for d, _dirs, files in self.view.walk(root):
            reld = d[len(root):].strip("\\")
            if reld.lower().split("\\", 1)[0] == "microsoft":
                continue
            for fn in files:
                rel = f"{d}\\{fn}"
                task_path = "\\" + (reld + "\\" if reld else "") + fn
                try:
                    raw = self.view.read(rel, 1 << 20)
                    info = parse_task_xml(raw)
                except (OSError, ET.ParseError, UnicodeDecodeError) as e:
                    self.notes.append(f"task {task_path}: unreadable ({e})")
                    continue
                code = "task.stored_credentials" if info.get("logon_type") == "Password" else "task.custom"
                cmds = "; ".join(info.get("commands", []))
                self.add(Item(f"task:{task_path.lower()}", "task", task_path, code, detail=cmds[:300],
                              publisher=info.get("author", ""), evidence=[f"%SystemRoot%\\System32\\Tasks{task_path}"]))

    def run_entries(self) -> None:
        targets: list[tuple[str, Optional[Key], WinEnv]] = []
        for rk in ("Run", "RunOnce"):
            targets.append((f"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\{rk}",
                            self.sw(f"Microsoft\\Windows\\CurrentVersion\\{rk}"), self.env))
        for u in self.users:
            if not u["sid"].startswith("S-1-5-21-"):
                continue
            h = self.user_hive(u)
            if h is None:
                continue
            uenv = self.env.for_user(u["profile"], u["sid"])
            for rk in ("Run", "RunOnce"):
                targets.append((f"HKU\\{u['sid']}\\Software\\Microsoft\\Windows\\CurrentVersion\\{rk}",
                                h.key(f"Software\\Microsoft\\Windows\\CurrentVersion\\{rk}"), uenv))
        sysroot = self.env.get("SystemRoot") or "C:\\Windows"
        for where, k, env in targets:
            for v in (k.values() if k else []):
                cmd = as_python(v)
                if not isinstance(cmd, str) or not cmd.strip():
                    continue
                exe = self.resolve_cmd(cmd, env)
                ff = self.file(exe)
                if exe and under(exe, sysroot) and ff.microsoft:
                    continue
                self.add(Item(f"run:{where.lower()}:{v.name.lower()}", "startup", v.name, "run.entry", publisher=ff.company,
                              path=exe or "", detail=cmd[:300], evidence=[where]))

    def odbc(self) -> None:
        srcs = [("HKLM\\SOFTWARE\\ODBC\\ODBC.INI", self.sw("ODBC\\ODBC.INI"))]
        for u in self.users:
            h = self.user_hive(u) if u["sid"].startswith("S-1-5-21-") else None
            if h is not None:
                srcs.append((f"HKU\\{u['sid']}\\Software\\ODBC\\ODBC.INI", h.key("Software\\ODBC\\ODBC.INI")))
        for where, k in srcs:
            ds = k.subkey("ODBC Data Sources") if k else None
            for v in (ds.values() if ds else []):
                self.add(Item(f"odbc:{where.lower()}:{v.name.lower()}", "odbc", v.name, "odbc.dsn32",
                              detail=f"driver: {as_python(v)}", evidence=[f"{where}\\{v.name}"]))

    def environment(self) -> None:
        k = self.ccs("Control\\Session Manager\\Environment")
        sysroot = self.env.get("SystemRoot") or "C:\\Windows"
        for v in (k.values() if k else []):
            val = as_python(v)
            if not isinstance(val, str):
                continue
            if v.name.lower() == "path":
                for ent in [e for e in val.split(";") if e.strip()]:
                    ex = normalize(ent, self.env)
                    if ex and not under(ex, sysroot):
                        self.add(Item(f"env:path:{ent.lower()}", "environment", f"Path entry {ent}", "env.var", path=ex,
                                      evidence=[f"HKLM\\SYSTEM\\{self.cs}\\Control\\Session Manager\\Environment\\Path"]))
                continue
            if v.name.lower() in DEFAULT_ENV:
                continue
            self.add(Item(f"env:{v.name.lower()}", "environment", v.name, "env.var", detail=val[:300],
                          evidence=[f"HKLM\\SYSTEM\\{self.cs}\\Control\\Session Manager\\Environment"]))

    # -- UWP, network, SxS ----------------------------------------------------
    def uwp(self) -> None:
        store = self.sw("Microsoft\\Windows\\CurrentVersion\\Appx\\AppxAllUserStore")
        if store is None:
            return
        provisioned: set[str] = set()
        for sub in ("Applications", "InboxApplications"):
            k = store.subkey(sub)
            for p in (k.subkeys() if k else []):
                provisioned.add(_family(p.name))
        for sidk in store.subkeys():
            if not sidk.name.startswith("S-1-5-21-"):
                continue
            for p in sidk.subkeys():
                fam = _family(p.name)
                if fam in provisioned or UWP_FRAMEWORK.match(p.name):
                    continue
                self.add(Item(f"uwp:{sidk.name.lower()}:{fam.lower()}", "uwp", p.name.split("_", 1)[0], "store.uwp_app",
                              detail=f"user {sidk.name}; package {p.name}",
                              evidence=[f"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Appx\\AppxAllUserStore\\{sidk.name}\\{p.name}"]))

    def network(self) -> None:
        ifs = self.ccs("Services\\Tcpip\\Parameters\\Interfaces")
        desc = adapter_descriptions(self.system, self.cs)
        for i in (ifs.subkeys() if ifs else []):
            if get(i, "EnableDHCP") != 0:
                continue
            ips = get(i, "IPAddress") or []
            ips = [x for x in (ips if isinstance(ips, list) else [ips]) if x and x != "0.0.0.0"]
            if not ips:
                continue
            masks = get(i, "SubnetMask") or []
            gw = get(i, "DefaultGateway") or []
            dns = get(i, "NameServer") or ""
            d = desc.get(i.name.lower(), {})
            self.add(Item(f"net:{i.name.lower()}", "network", d.get("description") or i.name, "netcfg.static",
                          detail=f"ip={','.join(ips)} mask={','.join(masks) if isinstance(masks, list) else masks} "
                                 f"gw={','.join(gw) if isinstance(gw, list) else gw} dns={dns}"
                                 + (f"; device {d['instance']}" if d.get("instance") else ""),
                          evidence=[f"HKLM\\SYSTEM\\{self.cs}\\Services\\Tcpip\\Parameters\\Interfaces\\{i.name}"]))

    def sxs(self) -> None:
        names = self.view.listdir("Windows\\WinSxS\\Manifests")
        seen: dict[str, list[str]] = {}
        for n in names:
            m = re.match(r"^x86_(?P<name>.+?)_(?P<tok>[0-9a-f]{16})_(?P<ver>[\d.]+)_(?P<cul>[^_]+)_[0-9a-f]+\.manifest$", n, re.I)
            if not m:
                continue
            tok, nm = m["tok"].lower(), m["name"]
            if tok in MS_SXS_TOKENS and not VC_RUNTIME_SXS.match(nm):
                continue
            if nm.lower().startswith("policy."):
                continue
            seen.setdefault(nm.lower(), []).append(m["ver"])
        for nm, vers in seen.items():
            self.add(Item(f"sxs:{nm}", "sxs", nm, "sxs.assembly", detail="versions " + ", ".join(sorted(set(vers))),
                          evidence=["%SystemRoot%\\WinSxS\\Manifests"]))

    # -- 16-bit scan ------------------------------------------------------------
    def programs_16bit(self) -> None:
        roots = ["Program Files"]
        for top in self.view.listdir(""):
            if top.lower() not in SKIP_TOP and self.view.isdir(top):
                roots.append(top)
        for u in self.users:
            if u.get("rel") and u["sid"].startswith("S-1-5-21-"):
                roots += [u["rel"] + "\\Desktop", u["rel"] + "\\Documents", u["rel"] + "\\Downloads"]
        if self.view.isfile("Windows\\System32\\ntvdm.exe"):
            self.add(Item("x16:ntvdm", "program16", "NTVDM (16-bit subsystem) is installed", "x16.ne_executable", outcome="info",
                          detail="x64 Windows has no NTVDM; any 16-bit program below stops working",
                          evidence=["%SystemRoot%\\System32\\ntvdm.exe"]))
        scanned = 0
        found: dict[str, list[tuple[str, str]]] = {}
        for r in roots:
            for d, _dirs, files in self.view.walk(r):
                for fn in files:
                    scanned += 1
                    if scanned > self.max_scan_files:
                        break
                    low = fn.lower()
                    if not (low.endswith(".exe") or low.endswith(".com") or low.endswith(".pif")):
                        continue
                    real = self.view.real(f"{d}\\{fn}")
                    if real is None or os.path.islink(real):
                        continue
                    try:
                        info = exefmt.classify_file(real)
                    except OSError:
                        continue
                    if info.is_16bit:
                        code = {"ne": "x16.ne_executable", "mz": "x16.dos_mz", "com": "x16.com"}[info.kind]
                        found.setdefault(d, []).append((fn, code))
                if scanned > self.max_scan_files:
                    break
            if scanned > self.max_scan_files:
                self.notes.append(f"16-bit scan stopped after {self.max_scan_files} files; results are partial")
                break
        for d, lst in found.items():
            codes = sorted({c for _, c in lst})
            code = "x16.ne_executable" if "x16.ne_executable" in codes else codes[0]
            self.add(Item(f"x16:{d.lower()}", "program16", f"{self.drive}\\{d}", code,
                          detail=f"{len(lst)} 16-bit program(s): " + ", ".join(sorted(f for f, _ in lst)[:20]),
                          path=f"{self.drive}\\{d}", files=[f"{self.drive}\\{d}\\{f}" for f, _ in lst][:200]))

    # -- linking --------------------------------------------------------------
    def link_to_apps(self) -> None:
        apps = getattr(self, "apps", [])
        for it in list(self.items.values()):
            if it.kind == "program16":
                for app, loc in apps:
                    if loc and it.path and under(it.path, loc):
                        it.related.append(app.id)
                        app.related.append(it.id)
                        app.reason_code = "app.is_16bit"
                continue
            if it.kind not in ("driver", "plugin", "service") or not it.path:
                continue
            for app, loc in apps:
                linked = bool(loc and under(it.path, loc))
                if not linked and it.publisher and app.publisher:
                    linked = _company(it.publisher) == _company(app.publisher) and len(_company(app.publisher)) > 2
                if not linked:
                    continue
                it.related.append(app.id)
                app.related.append(it.id)
                if app.reason_code == "app.is_16bit":
                    continue
                if it.reason_code == "driver.kernel_x86" and app.reason_code in ("app.win32", "app.msi", "app.msi_no_cache"):
                    app.reason_code = "app.has_kernel_driver"
                elif it.kind == "plugin" and ITEM_REASONS[it.reason_code][0] == "wont_work" and \
                        app.reason_code in ("app.win32", "app.msi", "app.msi_no_cache"):
                    app.reason_code = "app.has_inproc_plugin"


def _company(s: str) -> str:
    s = re.sub(r"[^a-z0-9 ]", " ", s.lower())
    words = [w for w in s.split() if w not in ("inc", "corp", "corporation", "ltd", "llc", "gmbh", "co", "the", "software", "technologies")]
    return words[0] if words else ""


def _family(full_name: str) -> str:
    parts = full_name.split("_")
    return f"{parts[0]}_{parts[-1]}" if len(parts) >= 2 else full_name


def build_env(system: Hive, software: Hive, cs: str) -> WinEnv:
    cv = software.key("Microsoft\\Windows NT\\CurrentVersion")
    sysroot = get(cv, "SystemRoot") or "C:\\Windows"
    cv2 = software.key("Microsoft\\Windows\\CurrentVersion")
    pl = software.key("Microsoft\\Windows NT\\CurrentVersion\\ProfileList")
    drive = sysroot[:2].upper()
    base = WinEnv.defaults_x86(sysroot, get(cv2, "ProgramFilesDir") or f"{drive}\\Program Files",
                               program_data=f"{drive}\\ProgramData", profiles=f"{drive}\\Users")
    v = dict(base.vars)
    pf_common = get(cv2, "CommonFilesDir")
    if pf_common:
        v["COMMONPROGRAMFILES"] = pf_common
    for name in ("ProgramData", "ProfilesDirectory", "Public", "Default"):
        val = get(pl, name)
        if val:
            v[name.upper() if name != "Default" else "DEFAULTUSERPROFILE"] = val
    env = system.key(cs + "\\Control\\Session Manager\\Environment")
    for val in (env.values() if env else []):
        x = as_python(val)
        if isinstance(x, str) and val.name.upper() not in ("PATH",):
            v.setdefault(val.name.upper(), x)
    w = WinEnv(v, drive)
    # expand values that reference each other (e.g. ProgramData=%SystemDrive%\ProgramData)
    w.vars = {k: w.expand(x) for k, x in w.vars.items()}
    if "ALLUSERSPROFILE" in w.vars and "PROGRAMDATA" in w.vars:
        w.vars["ALLUSERSPROFILE"] = w.vars["PROGRAMDATA"]
    return w


def adapter_descriptions(system: Hive, cs: str) -> dict[str, dict]:
    """NetCfgInstanceId (lowercase GUID) -> {description, instance (device instance path)}."""
    out: dict[str, dict] = {}
    cls = system.key(cs + "\\Control\\Class\\{4d36e972-e325-11ce-bfc1-08002be10318}")
    by_driver: dict[str, dict] = {}
    for k in (cls.subkeys() if cls else []):
        g = (get(k, "NetCfgInstanceId") or "").lower()
        if g:
            d = {"description": get(k, "DriverDesc") or ""}
            out[g] = d
            by_driver[("{4d36e972-e325-11ce-bfc1-08002be10318}\\" + k.name).lower()] = d
    enum = system.key(cs + "\\Enum")
    for bus in (enum.subkeys() if enum else []):
        if bus.name.upper() not in ("PCI", "USB", "ROOT", "VMBUS", "SWD"):
            continue
        for dev in bus.subkeys():
            for inst in dev.subkeys():
                drv = (get(inst, "Driver") or "").lower()
                if drv in by_driver:
                    by_driver[drv]["instance"] = f"{bus.name}\\{dev.name}\\{inst.name}"
    return out


def parse_task_xml(raw: bytes) -> dict:
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        text = raw.decode("utf-16")
    else:
        text = raw.decode("utf-8-sig", "replace")
    text = re.sub(r"^<\?xml[^>]*\?>", "", text.lstrip())
    root = ET.fromstring(text)
    ns = ""
    if root.tag.startswith("{"):
        ns = root.tag[:root.tag.index("}") + 1]
    out: dict = {"commands": []}
    a = root.find(f"{ns}RegistrationInfo/{ns}Author")
    if a is not None and a.text:
        out["author"] = a.text
    p = root.find(f"{ns}Principals/{ns}Principal")
    if p is not None:
        lt = p.find(f"{ns}LogonType")
        uid = p.find(f"{ns}UserId")
        out["logon_type"] = lt.text if lt is not None else None
        out["user"] = uid.text if uid is not None else None
    for ex in root.findall(f"{ns}Actions/{ns}Exec"):
        c = ex.find(f"{ns}Command")
        args = ex.find(f"{ns}Arguments")
        if c is not None and c.text:
            out["commands"].append(c.text + ((" " + args.text) if args is not None and args.text else ""))
    return out
