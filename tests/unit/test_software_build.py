"""SOFTWARE build (DESIGN §6.2/6.3/6.5) on synthetic x86 baseline / x86 source / x64 image hives."""
import copy

import pytest

from x2x.core.paths import WinEnv
from x2x.core.rewrite import PathRewriter
from x2x.hive.regf import REG_BINARY, REG_DWORD, REG_EXPAND_SZ, REG_SZ, Hive, write_hive
from x2x.hive.tree import from_dict
from x2x.plan.software import Rules, SoftwareBuild

TS = 0x01DB0000_00000000
CLSID_ACME, CLSID_MS, CLSID_MSNEW = "{A1C0E000-0000-4000-8000-00000000AC01}", "{86C86720-42A0-1069-A2E8-08002B30309D}", \
    "{9E9E9E9E-0000-4000-8000-000000000001}"
SID = "S-1-5-21-1111111111-2222222222-3333333333-1001"
PACKED = "1111111122223333444455555555555"


def sz(s):
    return REG_SZ, (s + "\0").encode("utf-16-le")


def esz(s):
    return REG_EXPAND_SZ, (s + "\0").encode("utf-16-le")


def dw(n):
    return REG_DWORD, n.to_bytes(4, "little")


def K(values=None, **keys):
    d = {}
    if values:
        d["values"] = values
    if keys:
        d["keys"] = keys
    return d


def tree(paths: dict) -> dict:
    """{'A\\B\\C': {values}} -> nested from_dict spec."""
    root: dict = {}
    for path, values in paths.items():
        node = root
        for part in path.split("\\"):
            node = node.setdefault("keys", {}).setdefault(part, {})
        if values:
            node.setdefault("values", {}).update(values)
    return root


CV, NT = "Microsoft\\Windows\\CurrentVersion", "Microsoft\\Windows NT\\CurrentVersion"

BASELINE = {
    CV: {"ProgramFilesDir": sz("C:\\Program Files")},
    CV + "\\Run": {"SecurityHealth": esz("%windir%\\system32\\SecurityHealthSystray.exe")},
    CV + "\\App Paths\\wordpad.exe": {"": esz("%ProgramFiles%\\Windows NT\\Accessories\\WORDPAD.EXE")},
    CV + "\\Uninstall": {},
    CV + "\\Component Based Servicing\\Packages\\Foo": {"x": dw(1)},
    CV + "\\Installer\\UserData\\S-1-5-18": {},
    CV + "\\OEMInformation": {},
    CV + "\\Policies\\System": {"EnableLUA": dw(1)},
    CV + "\\Explorer\\ShellIconOverlayIdentifiers": {},
    NT: {"RegisteredOwner": sz("user"), "ProductName": sz("Windows 10 Pro"), "InstallDate": dw(1000)},
    NT + "\\Winlogon": {"Shell": sz("explorer.exe"), "DefaultUserName": sz("user")},
    NT + "\\Fonts": {"Arial (TrueType)": sz("arial.ttf")},
    NT + "\\ProfileList\\S-1-5-18": {"ProfileImagePath": esz("%systemroot%\\system32\\config\\systemprofile")},
    "Microsoft\\Cryptography": {"MachineGuid": sz("baseline-guid")},
    "Microsoft\\Internet Explorer": {},
    "Classes\\.txt": {"": sz("txtfile")},
    "Classes\\CLSID\\" + CLSID_MS + "\\InprocServer32": {"": esz("%SystemRoot%\\System32\\shell32.dll")},
    "Clients\\Mail": {},
}

SOURCE_EXTRA = {
    "Acme\\Suite": {"InstallDir": sz("C:\\Program Files\\Acme\\"), "Version": sz("4.2"),
                    "Blob": (REG_BINARY, b"\x01\x02" + "C:\\Program Files\\Acme\\a.exe".encode("utf-16-le"))},
    "Acme\\Suite\\Plugins": {"Path": esz("%ProgramFiles%\\Acme\\plugins")},
    "Contoso": {"A": sz("new"), "B": sz("source")},
    CV + "\\Run": {"AcmeTray": sz('"C:\\Program Files\\Acme\\tray.exe" /min')},
    CV + "\\App Paths\\acme.exe": {"": sz("C:\\Program Files\\Acme\\acme.exe"), "Path": sz("C:\\Program Files\\Acme")},
    CV + "\\Uninstall\\AcmeSuite": {"DisplayName": sz("Acme Suite"), "UninstallString": sz('"C:\\Program Files\\Acme\\uninst.exe"')},
    CV + "\\Component Based Servicing\\Packages\\Bar": {"x": dw(2)},
    CV + "\\Installer\\UserData\\S-1-5-18\\Products\\" + PACKED + "\\InstallProperties":
        {"LocalPackage": sz("C:\\Windows\\Installer\\1234.msi"), "InstallLocation": sz("C:\\Program Files\\Contoso\\")},
    CV + "\\OEMInformation": {"Manufacturer": sz("Fabrikam")},
    CV + "\\Policies\\System": {"EnableLUA": dw(0)},
    CV + "\\Explorer\\ShellIconOverlayIdentifiers\\ AcmeOverlay": {"": sz(CLSID_ACME)},
    CV + "\\NewCUKey": {"v": dw(1)},
    NT: {"RegisteredOwner": sz("alice"), "InstallDate": dw(2000)},
    NT + "\\Winlogon": {"Shell": sz("acmeshell.exe"), "DefaultUserName": sz("alice"), "DefaultPassword": sz("hunter2")},
    NT + "\\Fonts": {"Acme Sans (TrueType)": sz("AcmeSans.ttf")},
    NT + "\\ProfileList\\" + SID: {"ProfileImagePath": esz("C:\\Users\\alice")},
    "Microsoft\\Cryptography": {"MachineGuid": sz("source-guid")},
    "Microsoft\\Internet Explorer\\Extensions\\{IEX}": {"Exec": sz("C:\\Program Files\\Acme\\ie.exe")},
    "Classes\\.acme": {"": sz("Acme.Document")},
    "Classes\\Acme.Document\\shell\\open\\command": {"": sz('"C:\\Program Files\\Acme\\acme.exe" "%1"')},
    "Classes\\CLSID\\" + CLSID_ACME + "\\InprocServer32": {"": sz("C:\\Program Files\\Acme\\ext.dll"),
                                                          "ThreadingModel": sz("Apartment")},
    "Classes\\CLSID\\" + CLSID_MSNEW: {"": sz("Windows thing a CU added")},
    "Clients\\Mail\\Acme Mail": {"DLLPath": sz("C:\\Program Files\\Acme\\mapi.dll")},
}

TARGET = {
    CV: {"ProgramFilesDir": sz("C:\\Program Files"), "ProgramFilesDir (x86)": sz("C:\\Program Files (x86)")},
    CV + "\\Run": {"SecurityHealth": esz("%windir%\\system32\\SecurityHealthSystray.exe")},
    CV + "\\App Paths\\wordpad.exe": {"": esz("%ProgramFiles%\\Windows NT\\Accessories\\WORDPAD.EXE")},
    CV + "\\Uninstall": {},
    CV + "\\Installer\\UserData\\S-1-5-18": {},
    CV + "\\OEMInformation": {},
    CV + "\\Policies\\System": {"EnableLUA": dw(1)},
    CV + "\\NewCUKey": {"v": dw(1)},
    CV + "\\Explorer\\ShellIconOverlayIdentifiers": {},
    NT: {"RegisteredOwner": sz("user"), "ProductName": sz("Windows 10 Pro"), "InstallDate": dw(3000)},
    NT + "\\Winlogon": {"Shell": sz("explorer.exe")},
    NT + "\\Fonts": {"Arial (TrueType)": sz("arial.ttf")},
    NT + "\\ProfileList\\S-1-5-18": {"ProfileImagePath": esz("%systemroot%\\system32\\config\\systemprofile")},
    "Microsoft\\Cryptography": {"MachineGuid": sz("image-guid")},
    "Classes\\.txt": {"": sz("txtfile")},
    "Classes\\CLSID\\" + CLSID_MS + "\\InprocServer32": {"": esz("%SystemRoot%\\System32\\shell32.dll")},
    "Classes\\CLSID\\" + CLSID_MSNEW: {"": sz("Windows thing a CU added")},
    "Classes\\WOW6432Node\\CLSID\\" + CLSID_MS + "\\InprocServer32": {"": esz("%SystemRoot%\\SysWOW64\\shell32.dll")},
    "Clients\\Mail": {},
    "WOW6432Node\\" + CV + "\\Run": {},
    "WOW6432Node\\" + NT: {"RegisteredOwner": sz("user")},
    "WOW6432Node\\Microsoft\\Cryptography": {},
    "WOW6432Node\\Microsoft\\Internet Explorer": {},
    "WOW6432Node\\Contoso": {"B": sz("target")},
}

RELOC = {"C:\\Program Files\\Acme": "C:\\Program Files (x86)\\Acme",
         "C:\\Program Files\\Contoso": "C:\\Program Files (x86)\\Contoso"}


def hive(paths: dict) -> Hive:
    return Hive(write_hive(from_dict("ROOT", tree(paths), timestamp=TS), timestamp=TS))


def source_paths() -> dict:
    src = copy.deepcopy(BASELINE)
    for k, v in SOURCE_EXTRA.items():
        src.setdefault(k, {}).update(v)
    return src


def build(with_baseline=True):
    rw = PathRewriter(RELOC, WinEnv.defaults_x86())
    b = SoftwareBuild(hive(source_paths()).root, hive(TARGET).root,
                      baseline_root=hive(BASELINE).root if with_baseline else None, rewriter=rw, timestamp=TS)
    out, report = b.run()
    data = write_hive(out, timestamp=TS)
    return Hive(data), report, data


@pytest.fixture(scope="module")
def built():
    return build()


def val(h: Hive, path: str, name: str):
    k = h.key(path)
    assert k is not None, path
    v = k.value(name)
    if v is None:
        return None
    if v.type in (REG_SZ, REG_EXPAND_SZ):
        return v.data.decode("utf-16-le").rstrip("\0")
    if v.type == REG_DWORD:
        return int.from_bytes(v.data, "little")
    return v.data


W = "WOW6432Node\\"


def test_third_party_vendor_key_goes_to_wow6432node_rewritten(built):
    h, rep, _ = built
    assert h.key("Acme") is None
    assert val(h, W + "Acme\\Suite", "InstallDir") == "C:\\Program Files (x86)\\Acme\\"
    assert val(h, W + "Acme\\Suite", "Version") == "4.2"
    assert val(h, W + "Acme\\Suite\\Plugins", "Path") == "%ProgramFiles(x86)%\\Acme\\plugins"
    # binary: carried byte-identical, mention reported
    assert val(h, W + "Acme\\Suite", "Blob") == dict(SOURCE_EXTRA["Acme\\Suite"])["Blob"][1]
    assert {"src": "Acme\\Suite", "value": "Blob", "notes": ["binary data mentions C:\\Program Files\\Acme"]} in rep["binary_mentions"]


def test_redirected_windows_keys_get_new_values_in_wow64_view(built):
    h, rep, _ = built
    assert val(h, W + CV + "\\Run", "AcmeTray") == '"C:\\Program Files (x86)\\Acme\\tray.exe" /min'
    assert val(h, CV + "\\Run", "AcmeTray") is None
    assert val(h, W + CV + "\\Uninstall\\AcmeSuite", "UninstallString") == '"C:\\Program Files (x86)\\Acme\\uninst.exe"'
    assert val(h, W + CV + "\\Explorer\\ShellIconOverlayIdentifiers\\ AcmeOverlay", "") == CLSID_ACME
    assert val(h, W + "Microsoft\\Internet Explorer\\Extensions\\{IEX}", "Exec") == "C:\\Program Files (x86)\\Acme\\ie.exe"


def test_shared_keys_stay_put(built):
    h, rep, _ = built
    assert val(h, CV + "\\App Paths\\acme.exe", "") == "C:\\Program Files (x86)\\Acme\\acme.exe"
    assert val(h, CV + "\\App Paths\\acme.exe", "Path") == "C:\\Program Files (x86)\\Acme"
    assert val(h, NT + "\\Fonts", "Acme Sans (TrueType)") == "AcmeSans.ttf"
    assert val(h, NT + "\\Fonts", "Arial (TrueType)") == "arial.ttf"
    assert val(h, NT + "\\ProfileList\\" + SID, "ProfileImagePath") == "C:\\Users\\alice"
    assert val(h, "Clients\\Mail\\Acme Mail", "DLLPath") == "C:\\Program Files (x86)\\Acme\\mapi.dll"
    assert val(h, "Classes\\.acme", "") == "Acme.Document"
    assert val(h, "Classes\\Acme.Document\\shell\\open\\command", "") == '"C:\\Program Files (x86)\\Acme\\acme.exe" "%1"'


def test_com_registrations(built):
    h, rep, _ = built
    assert h.key("Classes\\CLSID\\" + CLSID_ACME) is None
    assert val(h, "Classes\\WOW6432Node\\CLSID\\" + CLSID_ACME + "\\InprocServer32", "") == "C:\\Program Files (x86)\\Acme\\ext.dll"
    assert val(h, "Classes\\WOW6432Node\\CLSID\\" + CLSID_ACME + "\\InprocServer32", "ThreadingModel") == "Apartment"
    # a CLSID the x64 image already has natively is Windows': not duplicated into WOW6432Node
    assert h.key("Classes\\WOW6432Node\\CLSID\\" + CLSID_MSNEW) is None
    assert {"op": "skip", "src": "Classes\\CLSID\\" + CLSID_MSNEW, "dst": "Classes\\WOW6432Node\\CLSID\\" + CLSID_MSNEW,
            "reason": "windows_owned_in_target"} in rep["ops"]
    # the image's own registrations are untouched
    assert val(h, "Classes\\WOW6432Node\\CLSID\\" + CLSID_MS + "\\InprocServer32", "") == "%SystemRoot%\\SysWOW64\\shell32.dll"


def test_rules_native_setting_windows(built):
    h, rep, _ = built
    # native: MSI registrations live in the 64-bit key on x64
    ip = CV + "\\Installer\\UserData\\S-1-5-18\\Products\\" + PACKED + "\\InstallProperties"
    assert val(h, ip, "InstallLocation") == "C:\\Program Files (x86)\\Contoso\\"
    assert val(h, ip, "LocalPackage") == "C:\\Windows\\Installer\\1234.msi"
    assert h.key(W + ip) is None
    # settings: allowlisted values carried (native and/or WOW64 view), others recorded
    assert val(h, "Microsoft\\Cryptography", "MachineGuid") == "source-guid"
    assert val(h, W + "Microsoft\\Cryptography", "MachineGuid") == "source-guid"
    assert val(h, NT, "RegisteredOwner") == "alice" and val(h, W + NT, "RegisteredOwner") == "alice"
    assert val(h, NT, "InstallDate") == 3000                     # Windows' own value: the image's
    assert val(h, CV + "\\OEMInformation", "Manufacturer") == "Fabrikam"
    assert val(h, W + CV + "\\OEMInformation", "Manufacturer") == "Fabrikam"
    assert val(h, CV + "\\Policies\\System", "EnableLUA") == 0
    assert val(h, NT + "\\Winlogon", "DefaultUserName") == "alice"
    assert val(h, NT + "\\Winlogon", "DefaultPassword") == "hunter2"
    assert val(h, NT + "\\Winlogon", "Shell") == "explorer.exe"  # not allowlisted: x64 default stands...
    assert {"src": NT + "\\Winlogon", "values": ["Shell"]} in rep["settings_not_carried"]   # ...and it's reported
    assert {"src": NT, "values": ["InstallDate"]} in rep["settings_not_carried"]
    # windows-owned subtrees: never carried
    assert h.key(CV + "\\Component Based Servicing") is None and h.key(W + CV + "\\Component Based Servicing") is None
    assert rep["skipped_windows_owned"][CV + "\\Component Based Servicing"] >= 1
    # a key a CU added that the image has natively: skipped, not duplicated
    assert h.key(W + CV + "\\NewCUKey") is None
    # secrets never appear in the report
    assert "hunter2" not in repr(rep)


def test_merge_never_overwrites_the_image(built):
    h, rep, _ = built
    assert val(h, W + "Contoso", "A") == "new"
    assert val(h, W + "Contoso", "B") == "target"
    assert {"op": "merge", "src": "Contoso", "dst": W + "Contoso", "added_values": ["A"], "kept_target_values": ["B"],
            "reason": "new"} in rep["ops"]


def test_untouched_image_content_survives(built):
    h, _, _ = built
    assert val(h, CV, "ProgramFilesDir (x86)") == "C:\\Program Files (x86)"
    assert val(h, CV + "\\Run", "SecurityHealth") == "%windir%\\system32\\SecurityHealthSystray.exe"
    assert val(h, CV + "\\App Paths\\wordpad.exe", "") == "%ProgramFiles%\\Windows NT\\Accessories\\WORDPAD.EXE"


def test_deterministic():
    _, r1, d1 = build()
    _, r2, d2 = build()
    assert r1 == r2 and d1 == d2
    assert r1["mode"] == "baseline"


def test_rewrites_are_recorded(built):
    _, rep, _ = built
    r = next(x for x in rep["rewrites"] if x["dst"] == W + CV + "\\Run" and x["value"] == "AcmeTray")
    assert r["changes"] == [{"before": "C:\\Program Files\\Acme", "after": "C:\\Program Files (x86)\\Acme",
                             "rule": "C:\\Program Files\\Acme"}]
    assert not any(x["value"] == "DefaultPassword" for x in rep["rewrites"])


def test_target_as_baseline_mode():
    h, rep, _ = build(with_baseline=False)
    assert rep["mode"] == "target-as-baseline"
    assert val(h, W + "Acme\\Suite", "InstallDir") == "C:\\Program Files (x86)\\Acme\\"
    assert val(h, W + CV + "\\Run", "AcmeTray") == '"C:\\Program Files (x86)\\Acme\\tray.exe" /min'
    assert val(h, "Microsoft\\Cryptography", "MachineGuid") == "source-guid"
    assert val(h, NT + "\\Winlogon", "Shell") == "explorer.exe"
    assert val(h, NT, "ProductName") == "Windows 10 Pro" and val(h, NT, "InstallDate") == 3000
    assert h.key(W + CV + "\\NewCUKey") is None
    assert rep["existing_values_not_carried"] > 0


def test_rules_file_is_valid():
    r = Rules.load()
    kinds = {x.kind for x in r.by_path.values()}
    assert kinds == {"windows", "native", "setting"}
    assert r.match(CV + "\\Component Based Servicing\\Packages\\X").kind == "windows"
    assert r.match(NT + "\\Winlogon").kind == "setting"
    assert r.match(NT + "\\Winlogon\\Notify") is None           # setting rules don't cover subkeys by default
    assert r.match("Policies\\Acme\\X").kind == "setting"       # ...unless subtree
