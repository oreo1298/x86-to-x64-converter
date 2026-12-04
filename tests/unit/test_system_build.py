"""SYSTEM build (DESIGN §6.3, §6.6, §8): synthetic x86 source, x86 baseline and x64 target."""
import copy

from x2x.core.paths import WinEnv
from x2x.core.rewrite import PathRewriter
from x2x.hive.regf import REG_BINARY, REG_DWORD, REG_EXPAND_SZ, REG_MULTI_SZ, REG_SZ, Hive, write_hive
from x2x.hive.tree import from_dict
from x2x.hive.values import dword, enc_multi, enc_sz, multi, sz
from x2x.plan.bootkey import boot_key_fingerprint
from x2x.plan.system import SystemBuild

TS = 0x01DB0000_00000000
PF, PF86 = "C:\\Program Files\\Acme", "C:\\Program Files (x86)\\Acme"
LSA_SRC = ("a1b2c3d4", "e5f60718", "293a4b5c", "6d7e8f90")
LSA_DST = ("00112233", "44556677", "8899aabb", "ccddeeff")
ENV = "Control\\Session Manager\\Environment"
FW = "Services\\SharedAccess\\Parameters\\FirewallPolicy\\FirewallRules"
RULE = "v2.30|Action=Allow|Active={}|Dir=In|Protocol=6|LPort=445|Name=@FirewallAPI.dll,-28502|"


def dw(n):
    return REG_DWORD, n.to_bytes(4, "little")


def s(text, t=REG_SZ):
    return t, enc_sz(text)


def ms(*items):
    return REG_MULTI_SZ, enc_multi(list(items))


def put(tree, path, values=None, cls=None):
    node = tree
    for part in path.split("\\"):
        node = node.setdefault("keys", {}).setdefault(part, {})
    node.setdefault("values", {}).update(values or {})
    if cls is not None:
        node["class"] = cls
    return node


def common(cs, lsa, name, path_value, extra_lsa=(), tz="Pacific Standard Time", lcid="00000409", spooler_start=2,
           core_active="FALSE"):
    t = {}
    put(t, "Select", {"Current": dw(1), "Default": dw(1), "LastKnownGood": dw(1), "Failed": dw(0)})
    for c in cs:
        p = f"{c}\\"
        put(t, p + "Control\\Lsa", {"Authentication Packages": ms("msv1_0", *extra_lsa), "LimitBlankPasswordUse": dw(1)})
        for part, cls in zip(("JD", "Skew1", "GBG", "Data"), lsa):
            put(t, p + f"Control\\Lsa\\{part}", cls=cls.encode("utf-16-le"))
        put(t, p + "Control\\ComputerName\\ComputerName", {"ComputerName": s(name)})
        put(t, p + "Control\\TimeZoneInformation", {"TimeZoneKeyName": s(tz), "Bias": dw(480 if tz.startswith("Pac") else 0xFFFFFFC4)})
        put(t, p + "Control\\Session Manager", {"BootExecute": ms("autocheck autochk *")})
        put(t, p + ENV, {"Path": s(path_value, REG_EXPAND_SZ), "TEMP": s("%SystemRoot%\\TEMP", REG_EXPAND_SZ)})
        put(t, p + "Control\\Nls\\Locale", {"": s(lcid)})
        put(t, p + "Control\\Nls\\CodePage", {"ACP": s("1252")})
        put(t, p + "Control\\Nls\\Language", {"InstallLanguage": s("0409")})
        put(t, p + "Services\\Spooler", {"Type": dw(0x110), "Start": dw(spooler_start),
                                         "ImagePath": s("%SystemRoot%\\System32\\spoolsv.exe", REG_EXPAND_SZ)})
        put(t, p + "Services\\Tcpip\\Parameters", {"Hostname": s(name), "NV Hostname": s(name)})
        put(t, p + "Services\\EventLog\\Application\\WinSrc", {"EventMessageFile": s("%SystemRoot%\\System32\\winsrc.dll")})
        put(t, p + FW, {"CoreNet-SMB": s(RULE.format(core_active))})
    return t


def source():
    t = common(["ControlSet001"], LSA_SRC, "CUST-PC", "%SystemRoot%\\system32;%SystemRoot%;" + PF + "\\bin;C:\\Tools",
               extra_lsa=("acmeauth",), tz="W. Europe Standard Time", lcid="00000407", spooler_start=4, core_active="TRUE")
    p = "ControlSet001\\"
    put(t, p + "Control\\Lsa", {"LmCompatibilityLevel": dw(5)})
    put(t, p + "Control\\Session Manager", {"BootExecute": ms("autocheck autochk *", "acmeboot")})
    put(t, p + ENV, {"ACME_HOME": s(PF), "PROCESSOR_ARCHITECTURE": s("x86")})
    put(t, p + "Services\\AcmeSvc", {"Type": dw(0x10), "Start": dw(2), "ImagePath": s(f'"{PF}\\svc.exe" -service', REG_EXPAND_SZ),
                                     "DependOnService": ms("Tcpip", "AcmeDrv")})
    put(t, p + "Services\\AcmeSvc\\Parameters", {"DataDir": s(PF + "\\data")})
    put(t, p + "Services\\AcmeSvc\\Enum", {"Count": dw(1)})
    put(t, p + "Services\\AcmeDrv", {"Type": dw(1), "Start": dw(1), "ImagePath": s("system32\\drivers\\acme.sys", REG_EXPAND_SZ)})
    put(t, p + "Services\\AcmeHost", {"Type": dw(0x20), "ImagePath": s("%SystemRoot%\\system32\\svchost.exe -k acme", REG_EXPAND_SZ)})
    put(t, p + "Services\\AcmeHost\\Parameters", {"ServiceDll": s(PF + "\\host.dll", REG_EXPAND_SZ)})
    put(t, p + "Services\\X86Only", {"Type": dw(0x10), "ImagePath": s("%SystemRoot%\\System32\\x86only.exe", REG_EXPAND_SZ)})
    put(t, p + "Services\\EventLog\\Application\\AcmeSource", {"EventMessageFile": s(PF + "\\msg.dll", REG_EXPAND_SZ)})
    put(t, p + "Services\\EventLog\\Acme\\Acme", {"EventMessageFile": s(PF + "\\msg.dll", REG_EXPAND_SZ)})
    put(t, p + FW, {"{ACME-1}": s(f"v2.30|Action=Allow|Active=TRUE|Dir=In|App={PF}\\svc.exe|Name=Acme|")})
    put(t, p + "Services\\LanmanServer\\Shares", {"Data": ms("Path=C:\\Data", "Type=0")})
    put(t, p + "Control\\SafeBoot\\Minimal\\AcmeSvc", {"": s("Service")})
    put(t, "MountedDevices", {"\\DosDevices\\C:": (REG_BINARY, bytes.fromhex("78563412") + (1048576).to_bytes(8, "little")),
                              "\\DosDevices\\D:": (REG_BINARY, bytes.fromhex("78563412") + (2 ** 33).to_bytes(8, "little"))})
    return t


def baseline():
    t = common(["ControlSet001"], LSA_SRC, "GOLDEN", "%SystemRoot%\\system32;%SystemRoot%")
    put(t, "ControlSet001\\Services\\X86Only", {"Type": dw(0x10), "ImagePath": s("%SystemRoot%\\System32\\x86only.exe", REG_EXPAND_SZ)})
    return t


def target():
    t = common(["ControlSet001", "ControlSet002"], LSA_DST, "MINWINPC",
               "%SystemRoot%\\system32;%SystemRoot%;%SYSTEMROOT%\\System32\\Wbem")
    for c in ("ControlSet001", "ControlSet002"):
        put(t, f"{c}\\{ENV}", {"PROCESSOR_ARCHITECTURE": s("AMD64")})
    put(t, "Select", {"LastKnownGood": dw(2)})
    put(t, "Setup", {"CmdLine": s("oobe\\windeploy.exe"), "SetupType": dw(0), "SystemSetupInProgress": dw(1),
                     "OOBEInProgress": dw(1), "SetupPhase": dw(4)})
    put(t, "MountedDevices", {"\\??\\Volume{reference-machine}": (REG_BINARY, b"\x01" * 12)})
    return t


def hive(spec):
    return Hive(write_hive(from_dict("ROOT", copy.deepcopy(spec), timestamp=TS), timestamp=TS))


def build(with_baseline=True, launcher=None):
    rw = PathRewriter({PF: PF86}, WinEnv.defaults_x86())
    src, tgt = hive(source()), hive(target())
    base = hive(baseline()).root if with_baseline else None
    out, rep = SystemBuild(src.root, tgt.root, baseline_root=base, rewriter=rw, timestamp=TS, launcher=launcher).run()
    data = write_hive(out, timestamp=TS)
    return Hive(data), rep, data


def val(h, path, name):
    k = h.key(path)
    v = k.value(name) if k is not None else None
    if v is None:
        return None
    if v.type in (REG_SZ, REG_EXPAND_SZ):
        return sz(v.data)
    if v.type == REG_MULTI_SZ:
        return multi(v.data)
    if v.type == REG_DWORD:
        return dword(v.data)
    return v.data


def nc(rep, **match):
    return [r for r in rep["not_carried"] if all(r.get(k) == m for k, m in match.items())]


def test_identity_settings_and_boot_key_in_every_control_set():
    h, rep, _ = build()
    assert rep["mode"] == "baseline" and rep["control_sets"] == ["ControlSet001", "ControlSet002"]
    assert rep["boot_key"]["control_sets"] == ["ControlSet001", "ControlSet002"]
    assert boot_key_fingerprint(h) == rep["boot_key"]["source_fingerprint"]
    for cs in ("ControlSet001", "ControlSet002"):
        assert val(h, f"{cs}\\Control\\ComputerName\\ComputerName", "ComputerName") == "CUST-PC"
        assert val(h, f"{cs}\\Services\\Tcpip\\Parameters", "NV Hostname") == "CUST-PC"
        assert val(h, f"{cs}\\Control\\TimeZoneInformation", "TimeZoneKeyName") == "W. Europe Standard Time"
        assert val(h, f"{cs}\\Control\\TimeZoneInformation", "Bias") == 0xFFFFFFC4
        assert val(h, f"{cs}\\Control\\Lsa", "LmCompatibilityLevel") == 5          # setting changed from baseline
        assert val(h, f"{cs}\\Control\\Lsa", "Authentication Packages") == ["msv1_0"]
    assert nc(rep, kind="plugin", value="Authentication Packages")[0]["items"] == ["acmeauth"]
    assert nc(rep, kind="plugin", value="BootExecute")[0]["items"] == ["acmeboot"]
    assert val(h, "ControlSet001\\Control\\Session Manager", "BootExecute") == ["autocheck autochk *"]


def test_services():
    h, rep, _ = build()
    cs = "ControlSet002"
    assert val(h, f"{cs}\\Services\\AcmeSvc", "ImagePath") == f'"{PF86}\\svc.exe" -service'
    assert val(h, f"{cs}\\Services\\AcmeSvc\\Parameters", "DataDir") == PF86 + "\\data"
    assert h.key(f"{cs}\\Services\\AcmeSvc\\Enum") is None                       # volatile: not carried
    assert h.key(f"{cs}\\Services\\AcmeDrv") is None and h.key(f"{cs}\\Services\\AcmeHost") is None
    assert nc(rep, name="AcmeDrv")[0]["reason"] == "driver.kernel_x86"
    assert nc(rep, name="AcmeHost")[0]["reason"] == "service.svchost_dll"
    assert nc(rep, name="X86Only")[0]["reason"] == "windows_x86_only"
    assert val(h, f"{cs}\\Services\\Spooler", "Start") == 4                       # the user disabled it on x86
    assert val(h, f"{cs}\\Control\\SafeBoot\\Minimal\\AcmeSvc", "") == "Service"
    assert any("AcmeSvc depends on AcmeDrv" in w for w in rep["warnings"])
    op = [o for o in rep["ops"] if o["op"] == "carry_service"]
    assert op == [{"op": "carry_service", "key": "Services\\AcmeSvc", "keys": 2, "values": 5,
                   "image_path": f'"{PF86}\\svc.exe" -service'}]


def test_event_log_environment_firewall_shares():
    h, rep, _ = build()
    cs = "ControlSet001"
    assert val(h, f"{cs}\\Services\\EventLog\\Application\\AcmeSource", "EventMessageFile") == PF86 + "\\msg.dll"
    assert val(h, f"{cs}\\Services\\EventLog\\Acme\\Acme", "EventMessageFile") == PF86 + "\\msg.dll"
    assert val(h, f"{cs}\\Services\\EventLog\\Application\\WinSrc", "EventMessageFile") == "%SystemRoot%\\System32\\winsrc.dll"
    path = h.key(f"{cs}\\{ENV}").value("Path")
    assert path.type == REG_EXPAND_SZ
    assert sz(path.data) == "%SystemRoot%\\system32;%SystemRoot%;%SYSTEMROOT%\\System32\\Wbem;" + PF86 + "\\bin;C:\\Tools"
    assert val(h, f"{cs}\\{ENV}", "ACME_HOME") == PF86
    assert val(h, f"{cs}\\{ENV}", "PROCESSOR_ARCHITECTURE") == "AMD64"
    assert val(h, f"{cs}\\{FW}", "{ACME-1}") == f"v2.30|Action=Allow|Active=TRUE|Dir=In|App={PF86}\\svc.exe|Name=Acme|"
    assert val(h, f"{cs}\\{FW}", "CoreNet-SMB") == RULE.format("TRUE")              # user enabled a Windows rule
    assert val(h, f"{cs}\\Services\\LanmanServer\\Shares", "Data") == ["Path=C:\\Data", "Type=0"]


def test_locale_mounted_devices_and_launcher():
    h, rep, _ = build(launcher="C:\\$X2X\\firstboot\\x2x-firstboot.cmd")
    assert rep["first_boot"] == [{"action": "set_system_locale", "lcid": "00000407", "acp": "1252"}]
    md = {v.name for v in h.key("MountedDevices").iter_values()}
    assert md == {"\\DosDevices\\C:", "\\DosDevices\\D:", "\\??\\Volume{reference-machine}"}
    assert val(h, "Setup", "CmdLine") == "C:\\$X2X\\firstboot\\x2x-firstboot.cmd"
    assert (val(h, "Setup", "SetupType"), val(h, "Setup", "OOBEInProgress")) == (2, 0)
    assert rep["setup_state"]["before"]["CmdLine"] == "oobe\\windeploy.exe"


def test_without_baseline_is_conservative():
    h, rep, _ = build(with_baseline=False)
    assert rep["mode"] == "target-as-baseline"
    cs = "ControlSet001"
    assert val(h, f"{cs}\\Services\\Spooler", "Start") == 2                       # can't tell a user change
    assert val(h, f"{cs}\\{FW}", "CoreNet-SMB") == RULE.format("FALSE")
    assert {(r["kind"], r["key"]) for r in nc(rep, reason="differs_from_target_no_baseline")} == {
        ("firewall_rule", FW), ("service_start", "Services\\Spooler")}
    assert h.key(f"{cs}\\Services\\X86Only") is not None                          # carried: indistinguishable
    assert val(h, f"{cs}\\Control\\ComputerName\\ComputerName", "ComputerName") == "CUST-PC"
    assert val(h, f"{cs}\\Control\\Lsa", "LmCompatibilityLevel") == 5


def test_deterministic():
    _, r1, d1 = build()
    _, r2, d2 = build()
    assert d1 == d2 and r1 == r2
