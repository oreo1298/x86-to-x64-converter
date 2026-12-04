"""Synthetic Windows 10 x86 installation for assess/plan tests (no real Windows data).

`build_tree(root)` writes a directory tree that looks like a mounted 32-bit
Windows 10 22H2 volume: real hives (written by x2x's own writer), PE files with real
version resources, 16-bit programs, task XML, a BCD. Everything is invented; the
names (Acme, Contoso, Fabrikam, alice) are placeholders.
"""
from __future__ import annotations

import os
import struct
from pathlib import Path
from typing import Optional

from x2x.core.exefmt import build_mz_dos, build_ne
from x2x.core.productkey import encode_product_key
from x2x.hive.regf import REG_BINARY, REG_DWORD, REG_EXPAND_SZ, REG_MULTI_SZ, REG_SZ, write_hive
from x2x.hive.secdesc import DEFAULT_KEY_SD
from x2x.hive.tree import from_dict

TS = 0x01DB0000_00000000
ALICE = "S-1-5-21-1111111111-2222222222-3333333333-1001"
NIC = "{6E1B1F4E-2C1D-4B8A-9C9D-0123456789AB}"
CLSID_SHELL = "{A1C0E000-0000-4000-8000-00000000AC01}"
CLSID_OVL = "{A1C0E000-0000-4000-8000-00000000AC02}"
CLSID_CP = "{A1C0E000-0000-4000-8000-00000000AC03}"
CLSID_MS = "{86C86720-42A0-1069-A2E8-08002B30309D}"
MSI_OK = "{11111111-2222-3333-4444-555555555555}"
MSI_NOCACHE = "{66666666-7777-8888-9999-AAAAAAAAAAAA}"
MS = "Microsoft Corporation"
ACME = "Acme Corp"


def sz(s: str) -> tuple[int, bytes]:
    return REG_SZ, (s + "\0").encode("utf-16-le")


def esz(s: str) -> tuple[int, bytes]:
    return REG_EXPAND_SZ, (s + "\0").encode("utf-16-le")


def msz(*items: str) -> tuple[int, bytes]:
    return REG_MULTI_SZ, ("".join(i + "\0" for i in items) + "\0").encode("utf-16-le")


def dw(n: int) -> tuple[int, bytes]:
    return REG_DWORD, struct.pack("<I", n)


# ---------------------------------------------------------------------------
# PE with a VS_VERSIONINFO resource
# ---------------------------------------------------------------------------

def _vs_node(key: str, value: bytes, typ: int, children: bytes = b"", value_len: Optional[int] = None) -> bytes:
    k = (key + "\0").encode("utf-16-le")
    hdr_len = 6 + len(k)
    pad1 = (-hdr_len) % 4
    body = k + bytes(pad1) + value
    pad2 = (-(hdr_len + pad1 + len(value))) % 4 if children else 0
    body += bytes(pad2) + children
    total = 6 + len(body)
    vl = value_len if value_len is not None else len(value)
    return struct.pack("<HHH", total, vl, typ) + body


def version_resource(strings: dict[str, str]) -> bytes:
    def s(key, val):
        v = (val + "\0").encode("utf-16-le")
        n = _vs_node(key, v, 1, value_len=len(val) + 1)
        return n + bytes((-len(n)) % 4)
    table = b"".join(s(k, v) for k, v in strings.items())
    st = _vs_node("040904b0", b"", 1, table)
    st += bytes((-len(st)) % 4)
    sfi = _vs_node("StringFileInfo", b"", 1, st)
    sfi += bytes((-len(sfi)) % 4)
    fixed = struct.pack("<IIIIIIIIIIIII", 0xFEEF04BD, 0x10000, 0x10000, 0, 0x10000, 0, 0x3F, 0, 0x40004, 1, 0, 0, 0)
    return _vs_node("VS_VERSION_INFO", fixed, 0, sfi)


def build_pe_versioned(company: str, *, product: str = "", description: str = "", version: str = "1.0.0.0",
                       machine: int = 0x14C, dll: bool = False, subsystem: int = 2) -> bytes:
    pe_plus = machine == 0x8664
    vs = version_resource({"CompanyName": company, "FileDescription": description or product or company,
                           "FileVersion": version, "ProductName": product or company})
    # .rsrc: root dir -> type 16 -> name 1 -> lang 0x409 -> data entry -> data
    rva = 0x1000

    def d(nid: int) -> bytes:
        return struct.pack("<IIHHHH", 0, 0, 0, 0, 0, 1)

    root = d(1) + struct.pack("<II", 16, 0x80000000 | 0x18)
    lvl2 = d(1) + struct.pack("<II", 1, 0x80000000 | 0x30)
    lvl3 = d(1) + struct.pack("<II", 0x409, 0x48)
    data_entry = struct.pack("<IIII", rva + 0x58, len(vs), 0, 0)
    rsrc = root + lvl2 + lvl3 + data_entry + bytes(0x58 - 0x48 - 16) + vs
    raw = rsrc + bytes((-len(rsrc)) % 0x200)
    b = bytearray(0x200)
    b[0:2] = b"MZ"
    struct.pack_into("<H", b, 0x18, 0x40)
    struct.pack_into("<I", b, 0x3C, 0x80)
    b[0x80:0x84] = b"PE\0\0"
    opt_size = 240 if pe_plus else 224
    chars = 0x0102 | (0x2000 if dll else 0)
    if pe_plus:
        chars = 0x0022 | (0x2000 if dll else 0)
    struct.pack_into("<HHIIIHH", b, 0x84, machine, 1, 0, 0, 0, opt_size, chars)
    opt = 0x98
    struct.pack_into("<H", b, opt, 0x20B if pe_plus else 0x10B)
    struct.pack_into("<II", b, opt + 32, 0x1000, 0x200)              # section / file alignment
    struct.pack_into("<HH", b, opt + 48, 6, 0)                       # subsystem version
    struct.pack_into("<II", b, opt + 56, 0x1000 + len(raw), 0x200)    # SizeOfImage, SizeOfHeaders
    struct.pack_into("<H", b, opt + 68, subsystem)
    nrva = opt + (108 if pe_plus else 92)
    struct.pack_into("<I", b, nrva, 16)
    dd = opt + (112 if pe_plus else 96)
    struct.pack_into("<II", b, dd + 2 * 8, rva, len(rsrc))
    sec = opt + opt_size
    struct.pack_into("<8sIIIIIIHHI", b, sec, b".rsrc", len(rsrc), rva, len(raw), 0x200, 0, 0, 0, 0, 0x40000040)
    return bytes(b) + raw


# ---------------------------------------------------------------------------
# Hives
# ---------------------------------------------------------------------------

def _keys(d: dict) -> dict:
    return {"keys": d}


def system_spec(*, arch="x86", firmware=1, hiberboot=0, pending=False, storage_service="storahci") -> dict:
    lsa_keys = {n: {"class": c.encode("utf-16-le")} for n, c in
                (("JD", "a1b2c3d4"), ("Skew1", "e5f60718"), ("GBG", "293a4b5c"), ("Data", "6d7e8f90"))}
    ctrl = {
        "values": {"PEFirmwareType": dw(firmware), "SystemBootDevice": sz("multi(0)disk(0)rdisk(0)partition(1)")},
        "keys": {
            "ComputerName": _keys({"ComputerName": {"values": {"ComputerName": sz("X2X-GOLDEN")}}}),
            "Session Manager": {
                "values": {"BootExecute": msz("autocheck autochk *", "autocheck acmeboot"),
                           **({"PendingFileRenameOperations": msz("\\??\\C:\\x.tmp", "")} if pending else {})},
                "keys": {
                    "AppCertDlls": {"values": {"AcmeCert": esz("%SystemRoot%\\system32\\acmecert.dll")}},
                    "Environment": {"values": {
                        "PROCESSOR_ARCHITECTURE": sz(arch), "OS": sz("Windows_NT"), "ComSpec": esz("%SystemRoot%\\system32\\cmd.exe"),
                        "Path": esz("%SystemRoot%\\system32;%SystemRoot%;%SystemRoot%\\System32\\Wbem;C:\\Tools\\bin"),
                        "ACME_HOME": sz("C:\\Program Files\\Acme"), "TEMP": esz("%SystemRoot%\\TEMP")}},
                    "Power": {"values": {"HiberbootEnabled": dw(hiberboot)}}}},
            "TimeZoneInformation": {"values": {"TimeZoneKeyName": sz("Mountain Standard Time")}},
            "Lsa": {"values": {"Authentication Packages": msz("msv1_0"), "Notification Packages": msz("scecli", "acmepwf"),
                               "Security Packages": msz('""')},
                    "keys": {**lsa_keys, "OSConfig": {"values": {"Security Packages": msz("kerberos", "msv1_0", "schannel")}}}},
            "Print": _keys({
                "Monitors": _keys({"Acme Port Monitor": {"values": {"Driver": sz("acmemon.dll")}},
                                   "Local Port": {"values": {"Driver": sz("localspl.dll")}}}),
                "Environments": _keys({"Windows NT x86": _keys({
                    "Drivers": _keys({"Version-3": _keys({
                        "Acme LaserJet 9000": {"values": {"Driver": sz("acmeprn.dll"), "Manufacturer": sz("Acme")}},
                        "Microsoft XPS Document Writer v4": {"values": {"Driver": sz("mxdwdrv.dll")}}})}),
                    "Print Processors": _keys({"winprint": {"values": {"Driver": sz("winprint.dll")}}})})}),
                "Printers": _keys({"Acme LaserJet 9000": {"values": {"Printer Driver": sz("Acme LaserJet 9000"), "Port": sz("IP_10.0.0.5")}},
                                   "Microsoft Print to PDF": {"values": {"Printer Driver": sz("Microsoft Print To PDF"), "Port": sz("PORTPROMPT:")}}}),
            }),
            "Class": _keys({"{4d36e972-e325-11ce-bfc1-08002be10318}": _keys({
                "0001": {"values": {"NetCfgInstanceId": sz(NIC), "DriverDesc": sz("Intel(R) PRO/1000 MT Network Connection")}}})}),
        },
    }
    winsock_entry = lambda path: {"values": {"PackedCatalogItem": (REG_BINARY, path.encode("latin-1") + bytes(260 - len(path) + 100))}}
    services = {
        "storahci": {"values": {"Type": dw(1), "Start": dw(0), "ImagePath": esz("System32\\drivers\\storahci.sys"), "Group": sz("SCSI Miniport")}},
        **({storage_service: {"values": {"Type": dw(1), "Start": dw(0), "ImagePath": esz(f"System32\\drivers\\{storage_service}.sys")}}}
           if storage_service != "storahci" else {}),
        "acmeflt": {"values": {"Type": dw(2), "Start": dw(0), "ImagePath": esz("\\SystemRoot\\System32\\drivers\\acmeflt.sys"),
                               "Group": sz("FSFilter Anti-Virus"), "DisplayName": sz("Acme Filter")}},
        "acmevd": {"values": {"Type": dw(1), "Start": dw(3), "ImagePath": esz("\\??\\C:\\Program Files\\Acme\\acmevd.sys")}},
        "oldvd": {"values": {"Type": dw(1), "Start": dw(4), "ImagePath": esz("System32\\drivers\\oldvd.sys")}},
        "AcmeSvc": {"values": {"Type": dw(0x10), "Start": dw(2), "ImagePath": esz("C:\\Program Files\\Acme\\acmesvc.exe -service"),
                               "DisplayName": sz("Acme Service")}},
        "AcmeShared": {"values": {"Type": dw(0x20), "Start": dw(2), "ImagePath": esz("%SystemRoot%\\system32\\svchost.exe -k acmegroup")},
                       "keys": {"Parameters": {"values": {"ServiceDll": esz("C:\\Program Files\\Acme\\acmesvc.dll")}}}},
        "Dhcp": {"values": {"Type": dw(0x20), "Start": dw(2), "ImagePath": esz("%SystemRoot%\\system32\\svchost.exe -k LocalServiceNetworkRestricted -p")},
                 "keys": {"Parameters": {"values": {"ServiceDll": esz("%SystemRoot%\\system32\\dhcpcore.dll")}}}},
        "Orphan": {"values": {"Type": dw(0x10), "Start": dw(3), "ImagePath": esz("C:\\Gone\\gone.exe")}},
        "Tcpip": _keys({"Parameters": {"values": {"Hostname": sz("X2X-GOLDEN"), "Domain": sz("")},
                                       "keys": {"Interfaces": _keys({NIC: {"values": {
                                           "EnableDHCP": dw(0), "IPAddress": msz("192.168.50.10"), "SubnetMask": msz("255.255.255.0"),
                                           "DefaultGateway": msz("192.168.50.1"), "NameServer": sz("192.168.50.1")}}})}}}),
        "WinSock2": _keys({"Parameters": _keys({"Protocol_Catalog9": _keys({"Catalog_Entries": _keys({
            "000000000001": winsock_entry("%SystemRoot%\\system32\\mswsock.dll"),
            "000000000002": winsock_entry("C:\\Program Files\\Acme\\acmelsp.dll")})})})}),
    }
    enum = {
        "ACPI": _keys({"GenuineIntel_-_x86_Family_6_Model_42_-_Intel(R)_Core(TM)_i5-2400_CPU_@_3.10GHz": _keys({"_0": {"values": {}}})}),
        "PCI": _keys({
            "VEN_8086&DEV_2922&SUBSYS_11001AF4&REV_02": _keys({"3&267a616a&0&FA": {"values": {
                "ClassGUID": sz("{4d36e96a-e325-11ce-bfc1-08002be10318}"), "Service": sz(storage_service),
                "DeviceDesc": sz("@mshdc.inf,%pci\\cc_010601.devicedesc%;Standard SATA AHCI Controller"),
                "HardwareID": msz("PCI\\VEN_8086&DEV_2922&SUBSYS_11001AF4&REV_02", "PCI\\VEN_8086&DEV_2922")}}}),
            "VEN_8086&DEV_100E&SUBSYS_11001AF4&REV_03": _keys({"3&267a616a&0&18": {"values": {
                "ClassGUID": sz("{4d36e972-e325-11ce-bfc1-08002be10318}"), "Service": sz("E1G60"),
                "Driver": sz("{4d36e972-e325-11ce-bfc1-08002be10318}\\0001")}}})}),
    }
    return {"sd": DEFAULT_KEY_SD, "keys": {
        "Select": {"values": {"Current": dw(1), "Default": dw(1), "LastKnownGood": dw(1)}},
        "ControlSet001": {"keys": {"Control": ctrl, "Services": {"keys": services}, "Enum": {"keys": enum}}},
    }}


def software_spec(*, build="19045", edition="Professional", product="Windows 10 Pro",
                  key="VK7JG-NPHTM-C97JM-9MPGT-3V66T", insider=False, lab=None, installation_type="Client") -> dict:
    lab = lab or ("19041.1.x86fre.vb_release.191206-1406" if not insider else "26100.1.x86fre.ge_prerelease.240101-1200")
    cv_nt = {"values": {
        "ProductName": sz(product), "EditionID": sz(edition), "CompositionEditionID": sz("Enterprise"),
        "CurrentBuild": sz(build), "CurrentBuildNumber": sz(build), "UBR": dw(5131), "DisplayVersion": sz("22H2"),
        "ReleaseId": sz("2009"), "InstallationType": sz(installation_type), "SystemRoot": sz("C:\\Windows"),
        "BuildLabEx": sz(lab),
        "DigitalProductId": (REG_BINARY, encode_product_key(key))},
        "keys": {
            "ProfileList": {"values": {"ProgramData": esz("%SystemDrive%\\ProgramData"), "ProfilesDirectory": esz("%SystemDrive%\\Users"),
                                       "Default": esz("%SystemDrive%\\Users\\Default"), "Public": esz("%SystemDrive%\\Users\\Public")},
                            "keys": {"S-1-5-18": {"values": {"ProfileImagePath": esz("%systemroot%\\system32\\config\\systemprofile")}},
                                     ALICE: {"values": {"ProfileImagePath": esz("C:\\Users\\alice")}}}},
            "Windows": {"values": {"AppInit_DLLs": sz(""), "LoadAppInit_DLLs": dw(0)}},
            "Winlogon": {"values": {"Shell": sz("explorer.exe")}},
        }}
    uninstall = {
        "AcmeSuite": {"values": {"DisplayName": sz("Acme Suite"), "Publisher": sz(ACME), "DisplayVersion": sz("4.2"),
                                 "InstallLocation": sz("C:\\Program Files\\Acme"), "UninstallString": sz("\"C:\\Program Files\\Acme\\uninst.exe\"")}},
        MSI_OK: {"values": {"DisplayName": sz("Contoso Tool"), "Publisher": sz("Contoso Ltd"), "DisplayVersion": sz("2.0"),
                            "WindowsInstaller": dw(1), "InstallLocation": sz("C:\\Program Files\\Contoso\\")}},
        MSI_NOCACHE: {"values": {"DisplayName": sz("Fabrikam Viewer"), "Publisher": sz("Fabrikam"), "WindowsInstaller": dw(1)}},
        "OldApp": {"values": {"DisplayName": sz("Old App 3.1"), "InstallLocation": sz("C:\\Program Files\\OldApp")}},
        "KB123": {"values": {"DisplayName": sz("Update for Contoso Tool"), "ParentKeyName": sz(MSI_OK)}},
        "Hidden": {"values": {"DisplayName": sz("Hidden component"), "SystemComponent": dw(1)}},
    }
    from x2x.assess.inventory import pack_guid
    cv = {"values": {"ProgramFilesDir": sz("C:\\Program Files"), "CommonFilesDir": sz("C:\\Program Files\\Common Files")},
          "keys": {
              "Uninstall": {"keys": uninstall},
              "Installer": _keys({"UserData": _keys({"S-1-5-18": _keys({"Products": _keys({
                  pack_guid(MSI_OK): _keys({"InstallProperties": {"values": {"LocalPackage": sz("C:\\Windows\\Installer\\1a2b3c.msi")}}})})})})}),
              "Run": {"values": {"AcmeTray": sz("\"C:\\Program Files\\Acme\\acmetray.exe\" /min"),
                                 "SecurityHealth": esz("%windir%\\system32\\SecurityHealthSystray.exe")}},
              "Shell Extensions": _keys({"Approved": {"values": {CLSID_SHELL: sz("Acme Shell"), CLSID_MS: sz("Recycle Bin")}}}),
              "Explorer": _keys({"ShellIconOverlayIdentifiers": _keys({" AcmeOverlay": {"values": {"": sz(CLSID_OVL)}}})}),
              "Authentication": _keys({"Credential Providers": _keys({CLSID_CP: {"values": {"": sz("Acme Logon")}}})}),
              "Appx": _keys({"AppxAllUserStore": _keys({
                  "Applications": _keys({"Microsoft.WindowsCalculator_10.1906.55.0_x86__8wekyb3d8bbwe": {}}),
                  ALICE: _keys({"SomeVendor.CoolApp_1.0.0.0_x86__abcdefghijk01": {},
                                "Microsoft.WindowsCalculator_10.2103.8.0_x86__8wekyb3d8bbwe": {},
                                "Microsoft.VCLibs.140.00_14.0.30704.0_x86__8wekyb3d8bbwe": {}})})}),
          }}
    classes = {"CLSID": _keys({
        CLSID_SHELL: {"values": {"": sz("Acme Shell Extension")}, "keys": {"InprocServer32": {"values": {"": sz("C:\\Program Files\\Acme\\acmeshell.dll")}}}},
        CLSID_OVL: {"keys": {"InprocServer32": {"values": {"": sz("C:\\Program Files\\Acme\\acmeshell.dll")}}}},
        CLSID_CP: {"keys": {"InprocServer32": {"values": {"": sz("acmecp.dll")}}}},
        CLSID_MS: {"keys": {"InprocServer32": {"values": {"": esz("%SystemRoot%\\system32\\shell32.dll")}}}},
    })}
    return {"sd": DEFAULT_KEY_SD, "keys": {
        "Classes": {"keys": classes},
        "Microsoft": {"keys": {
            "Windows NT": _keys({"CurrentVersion": cv_nt}),
            "Windows": _keys({"CurrentVersion": cv}),
            "Cryptography": {"values": {"MachineGuid": sz("0f0e0d0c-0b0a-4909-8807-060504030201")}},
            "Security Center": _keys({"Provider": _keys({"Av": _keys({"{D68DDC3A-831F-4FAE-9E44-DA132C1ACF46}": {"values": {"DISPLAYNAME": sz("Windows Defender")}},
                                                                     "{A1C0E000-0000-4000-8000-00000000AC09}": {"values": {"DISPLAYNAME": sz("Acme Antivirus")}}})})}),
        }},
        "ODBC": _keys({"ODBC.INI": _keys({"ODBC Data Sources": {"values": {"AcmeDB": sz("SQL Server")}}})}),
    }}


def ntuser_spec() -> dict:
    return {"sd": DEFAULT_KEY_SD, "keys": {"Software": _keys({"Microsoft": _keys({"Windows": _keys({"CurrentVersion": _keys({
        "Run": {"values": {"AliceTool": sz("C:\\Users\\alice\\AppData\\Local\\AliceTool\\tool.exe --tray")}},
        "Uninstall": _keys({"AliceTool": {"values": {"DisplayName": sz("Alice Tool"), "Publisher": sz("Tiny Dev"),
                                                     "InstallLocation": sz("C:\\Users\\alice\\AppData\\Local\\AliceTool")}}}),
    })})})})}}


def bcd_spec(extra_loader: bool = False) -> dict:
    def loader(desc, winpe=False):
        els = {"12000004": {"values": {"Element": sz(desc)}}, "12000002": {"values": {"Element": sz("\\Windows\\system32\\winload.exe")}},
               "22000002": {"values": {"Element": sz("\\Windows")}}}
        if winpe:
            els["26000022"] = {"values": {"Element": (REG_BINARY, b"\x01")}}
        return {"keys": {"Description": {"values": {"Type": dw(0x10200003)}}, "Elements": {"keys": els}}}
    objs = {"{9dea862c-5cdd-4e70-acc1-f32b344d4795}": {"keys": {"Description": {"values": {"Type": dw(0x10100002)}}}},
            "{0b5f7a3e-1111-11ef-9c2a-a1b2c3d4e5f6}": loader("Windows 10"),
            "{0b5f7a3f-1111-11ef-9c2a-a1b2c3d4e5f6}": loader("Windows Recovery Environment", winpe=True)}
    if extra_loader:
        objs["{0b5f7a40-1111-11ef-9c2a-a1b2c3d4e5f6}"] = loader("Windows 7")
    return {"sd": DEFAULT_KEY_SD, "keys": {"Objects": {"keys": objs}, "Description": {"values": {"KeyName": sz("BCD00000000")}}}}


def task_xml(command: str, logon: str = "InteractiveToken", author: str = "Acme") -> bytes:
    x = f"""<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Author>{author}</Author></RegistrationInfo>
  <Principals><Principal id="Author"><UserId>{ALICE}</UserId><LogonType>{logon}</LogonType></Principal></Principals>
  <Actions Context="Author"><Exec><Command>{command}</Command><Arguments>/quiet</Arguments></Exec></Actions>
</Task>"""
    return b"\xff\xfe" + x.encode("utf-16-le")


# ---------------------------------------------------------------------------
# Tree
# ---------------------------------------------------------------------------

def _w(root: Path, rel: str, data: bytes) -> None:
    p = root.joinpath(*rel.split("\\"))
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(data)


def _hive(spec: dict) -> bytes:
    return write_hive(from_dict("ROOT", spec, timestamp=TS), minor=5, timestamp=TS)


def build_tree(root, *, system_kw: Optional[dict] = None, software_kw: Optional[dict] = None, hibernated: bool = False,
               syswow64: bool = False, extra_loader: bool = False) -> Path:
    root = Path(root)
    cfg = "Windows\\System32\\config\\"
    _w(root, cfg + "SYSTEM", _hive(system_spec(**(system_kw or {}))))
    _w(root, cfg + "SOFTWARE", _hive(software_spec(**(software_kw or {}))))
    _w(root, cfg + "SAM", _hive({"sd": DEFAULT_KEY_SD, "keys": {"SAM": {"keys": {"Domains": {}}}}}))
    _w(root, cfg + "SECURITY", _hive({"sd": DEFAULT_KEY_SD, "keys": {"Policy": {"keys": {"PolAdtEv": {}}}}}))
    _w(root, cfg + "DEFAULT", _hive({"sd": DEFAULT_KEY_SD, "keys": {"Software": {}}}))
    _w(root, "Users\\alice\\NTUSER.DAT", _hive(ntuser_spec()))
    _w(root, "Boot\\BCD", _hive(bcd_spec(extra_loader)))
    _w(root, "bootmgr", b"BOOTMGR-STUB")
    ms = lambda desc, **kw: build_pe_versioned(MS, product="Microsoft® Windows® Operating System", description=desc, **kw)
    acme = lambda desc, **kw: build_pe_versioned(ACME, product="Acme Suite", description=desc, **kw)
    files = {
        "Windows\\System32\\drivers\\storahci.sys": ms("MS AHCI 1.0 Standard Driver", subsystem=1),
        "Windows\\System32\\drivers\\acmeflt.sys": acme("Acme realtime filter", subsystem=1),
        "Windows\\System32\\drivers\\oldvd.sys": build_pe_versioned("Old Virtual Drive Inc", subsystem=1),
        "Program Files\\Acme\\acmevd.sys": acme("Acme virtual disk", subsystem=1),
        "Program Files\\Acme\\acmesvc.exe": acme("Acme service"),
        "Program Files\\Acme\\acmesvc.dll": acme("Acme service DLL", dll=True),
        "Program Files\\Acme\\acmetray.exe": acme("Acme tray"),
        "Program Files\\Acme\\acmeshell.dll": acme("Acme shell extension", dll=True),
        "Program Files\\Acme\\acmelsp.dll": acme("Acme web shield LSP", dll=True),
        "Program Files\\Acme\\uninst.exe": acme("Uninstaller"),
        "Program Files\\Contoso\\contoso.exe": build_pe_versioned("Contoso Ltd", product="Contoso Tool"),
        "Windows\\System32\\acmecp.dll": acme("Acme credential provider", dll=True),
        "Windows\\System32\\acmepwf.dll": acme("Acme password filter", dll=True),
        "Windows\\System32\\acmemon.dll": acme("Acme port monitor", dll=True),
        "Windows\\System32\\localspl.dll": ms("Local Spooler", dll=True),
        "Windows\\System32\\shell32.dll": ms("Windows Shell Common Dll", dll=True),
        "Windows\\System32\\svchost.exe": ms("Host Process for Windows Services"),
        "Windows\\System32\\dhcpcore.dll": ms("DHCP Client Service", dll=True),
        "Windows\\System32\\mswsock.dll": ms("Microsoft Windows Sockets 2.0 Service Provider", dll=True),
        "Windows\\System32\\SecurityHealthSystray.exe": ms("Windows Security notification icon"),
        "Windows\\System32\\spool\\drivers\\w32x86\\3\\acmeprn.dll": acme("Acme printer driver", dll=True),
        "Windows\\System32\\spool\\drivers\\w32x86\\3\\mxdwdrv.dll": ms("XPS driver", dll=True),
        "Windows\\System32\\spool\\prtprocs\\w32x86\\winprint.dll": ms("Print processor", dll=True),
        "Users\\alice\\AppData\\Local\\AliceTool\\tool.exe": build_pe_versioned("Tiny Dev"),
        "Program Files\\OldApp\\OLDAPP.EXE": build_ne(),
        "Program Files\\OldApp\\SETUP.COM": b"\xB4\x4C\xCD\x21",
        "Program Files\\OldApp\\DOSUTIL.EXE": build_mz_dos(),
        "Program Files\\OldApp\\README.TXT": b"not a program",
        "DOSGAMES\\GAME.EXE": build_mz_dos(),
        "Windows\\Installer\\1a2b3c.msi": b"\xD0\xCF\x11\xE0 fake msi",
        "Windows\\WinSxS\\Manifests\\x86_microsoft.vc90.crt_1fc8b3b9a1e18e3b_9.0.30729.9625_none_508ef7e4bcbbe589.manifest": b"<assembly/>",
        "Windows\\WinSxS\\Manifests\\x86_microsoft-windows-shell32_31bf3856ad364e35_10.0.19041.1_none_0123456789abcdef.manifest": b"<assembly/>",
        "Windows\\WinSxS\\Manifests\\x86_acme.runtime_0123456789abcdef_1.0.0.0_none_00000000deadbeef.manifest": b"<assembly/>",
        "Windows\\System32\\Tasks\\AcmeUpdate": task_xml("C:\\Program Files\\Acme\\acmesvc.exe"),
        "Windows\\System32\\Tasks\\Nightly Backup": task_xml("C:\\Tools\\bin\\backup.cmd", logon="Password", author="alice"),
        "Windows\\System32\\Tasks\\Microsoft\\Windows\\Defrag\\ScheduledDefrag": task_xml("%windir%\\system32\\defrag.exe", author="Microsoft"),
        "Windows\\System32\\Recovery\\ReAgent.xml": b'<?xml version="1.0"?><WindowsRE version="2.0"><WinreBCD id="{0b5f7a3f-1111-11ef-9c2a-a1b2c3d4e5f6}"/>'
                                                    b'<WinreLocation path="\\Recovery\\WindowsRE" id="0" offset="1048576" guid="{00000000-0000-0000-0000-000000000000}"/>'
                                                    b'<InstallState state="1"/></WindowsRE>',
        "pagefile.sys": bytes(4096),
        "hiberfil.sys": (b"HIBR" if hibernated else b"\0\0\0\0") + bytes(4092),
        "Windows\\explorer.exe": ms("Windows Explorer"),
    }
    for rel, data in files.items():
        _w(root, rel, data)
    if syswow64:
        (root / "Windows" / "SysWOW64").mkdir(parents=True, exist_ok=True)
    os.makedirs(root / "ProgramData", exist_ok=True)
    return root
