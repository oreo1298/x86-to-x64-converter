"""Per-user hive rebuild (DESIGN §6.3): NTUSER.DAT rewrite, UsrClass.dat WOW64 move."""
from x2x.core.paths import WinEnv
from x2x.core.rewrite import PathRewriter
from x2x.hive.regf import REG_BINARY, REG_EXPAND_SZ, REG_MULTI_SZ, REG_SZ, Hive, write_hive
from x2x.hive.tree import from_dict
from x2x.plan.userhive import UserHiveBuild

TS = 0x01DB0000_00000000
PF, PF86 = "C:\\Program Files\\Acme", "C:\\Program Files (x86)\\Acme"
CLSID = "{A1C0E000-0000-4000-8000-00000000AC01}"
LAYERS = "Software\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Layers"
MUI = "Local Settings\\Software\\Microsoft\\Windows\\Shell\\MuiCache"


def sz(s, t=REG_SZ):
    return t, (s + "\0").encode("utf-16-le")


def tree(paths: dict) -> dict:
    root: dict = {}
    for path, values in paths.items():
        node = root
        for part in path.split("\\"):
            node = node.setdefault("keys", {}).setdefault(part, {})
        node.setdefault("values", {}).update(values)
    return root


def build(paths, kind):
    h = Hive(write_hive(from_dict("ROOT", tree(paths), timestamp=TS), timestamp=TS))
    rw = PathRewriter({PF: PF86}, WinEnv.defaults_x86())
    out, rep = UserHiveBuild(h.root, kind, rw, timestamp=TS).run()
    return Hive(write_hive(out, timestamp=TS)), rep


def s(h, path, name):
    v = h.key(path).value(name)
    return v.data.decode("utf-16-le").rstrip("\0") if v.type in (REG_SZ, REG_EXPAND_SZ) else v.data


def test_ntuser_strings_and_value_names_rewritten():
    blob = (REG_BINARY, b"\x00" + (PF + "\\a.exe").encode("utf-16-le"))
    h, rep = build({
        "Software\\Acme\\Settings": {"LastDir": sz(PF + "\\data"), "Blob": blob,
                                     "Recent": (REG_MULTI_SZ, (PF + "\\1.doc\0D:\\x.doc\0\0").encode("utf-16-le"))},
        "Software\\Microsoft\\Windows\\CurrentVersion\\Run": {"AcmeTray": sz(f'"{PF}\\tray.exe" /min')},
        LAYERS: {PF + "\\old.exe": sz("~ WINXPSP3")},
        "Environment": {"ACME": sz("%ProgramFiles%\\Acme", REG_EXPAND_SZ), "TEMP": sz("%USERPROFILE%\\AppData\\Local\\Temp", REG_EXPAND_SZ)},
    }, "ntuser")
    assert s(h, "Software\\Acme\\Settings", "LastDir") == PF86 + "\\data"
    assert s(h, "Software\\Acme\\Settings", "Recent") == (PF86 + "\\1.doc\0D:\\x.doc\0\0").encode("utf-16-le")
    assert s(h, "Software\\Acme\\Settings", "Blob") == blob[1]                       # binary: untouched...
    assert rep["binary_mentions"] == [{"key": "Software\\Acme\\Settings", "value": "Blob",
                                       "notes": ["binary data mentions " + PF]}]      # ...and reported
    assert s(h, "Software\\Microsoft\\Windows\\CurrentVersion\\Run", "AcmeTray") == f'"{PF86}\\tray.exe" /min'
    assert h.key(LAYERS).value(PF + "\\old.exe") is None
    assert s(h, LAYERS, PF86 + "\\old.exe") == "~ WINXPSP3"
    assert rep["renamed_values"] == [{"key": LAYERS, "before": PF + "\\old.exe", "after": PF86 + "\\old.exe"}]
    assert s(h, "Environment", "ACME") == "%ProgramFiles(x86)%\\Acme"
    assert s(h, "Environment", "TEMP") == "%USERPROFILE%\\AppData\\Local\\Temp"
    assert h.key("WOW6432Node") is None                                              # HKCU\Software is shared
    assert len(rep["rewrites"]) == 4


def test_usrclass_moves_redirected_classes():
    h, rep = build({
        f"CLSID\\{CLSID}\\InprocServer32": {"": sz(PF + "\\ext.dll"), "ThreadingModel": sz("Apartment")},
        "Interface\\{I}\\ProxyStubClsid32": {"": sz(CLSID)},
        "Acme.Doc\\shell\\open\\command": {"": sz(f'"{PF}\\a.exe" "%1"')},
        ".acme": {"": sz("Acme.Doc")},
        MUI: {PF + "\\a.exe.FriendlyAppName": sz("Acme")},
    }, "usrclass")
    assert h.key("CLSID") is None and h.key("Interface") is None
    assert s(h, f"WOW6432Node\\CLSID\\{CLSID}\\InprocServer32", "") == PF86 + "\\ext.dll"
    assert s(h, f"WOW6432Node\\CLSID\\{CLSID}\\InprocServer32", "ThreadingModel") == "Apartment"
    assert s(h, "WOW6432Node\\Interface\\{I}\\ProxyStubClsid32", "") == CLSID
    assert s(h, "Acme.Doc\\shell\\open\\command", "") == f'"{PF86}\\a.exe" "%1"'
    assert s(h, ".acme", "") == "Acme.Doc"
    assert s(h, MUI, PF86 + "\\a.exe.FriendlyAppName") == "Acme"
    assert [m["src"] for m in rep["moved_to_wow6432node"]] == ["CLSID", "Interface"]


def test_deterministic_and_no_rewriter():
    paths = {"Software\\Acme": {"P": sz(PF)}}
    a, ra = build(paths, "ntuser")
    b, rb = build(paths, "ntuser")
    assert bytes(a.buf) == bytes(b.buf) and ra == rb
    h = Hive(write_hive(from_dict("ROOT", tree(paths), timestamp=TS), timestamp=TS))
    out, rep = UserHiveBuild(h.root, "ntuser", None).run()
    assert Hive(write_hive(out, timestamp=TS)).key("Software\\Acme").value("P").data == sz(PF)[1]
