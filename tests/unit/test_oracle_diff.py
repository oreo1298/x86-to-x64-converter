"""tools/oracle/oracle_diff.py on four synthetic fixtures (TR-002 dry run)."""
import gzip
import importlib.util
import json
from pathlib import Path

from x2x.hive.regf import REG_DWORD, REG_EXPAND_SZ, REG_SZ, write_hive
from x2x.hive.tree import from_dict
from x2x.hive.values import enc_sz

TS = 0x01DB0000_00000000
SPEC = importlib.util.spec_from_file_location("oracle_diff", Path(__file__).parents[2] / "tools/oracle/oracle_diff.py")
od = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(od)

CLSID = "{A1C0E000-0000-4000-8000-00000000C001}"
SID = "S-1-5-21-111-222-333-1001"


def s(x, t=REG_SZ):
    return t, enc_sz(x)


def put(tree, path, values=None):
    node = tree
    for part in path.split("\\"):
        node = node.setdefault("keys", {}).setdefault(part, {})
    node.setdefault("values", {}).update(values or {})


def fixture(root: Path, name: str, x64: bool, corpus: bool, extra=None):
    d = root / name
    (d / "hives/saved").mkdir(parents=True)
    pf = "C:\\Program Files (x86)" if x64 else "C:\\Program Files"
    pfs = "C:\\PROGRA~2" if x64 else "C:\\PROGRA~1"
    wow = "WOW6432Node\\" if x64 else ""
    cwow = "Classes\\WOW6432Node\\" if x64 else "Classes\\"
    sw, sy, nt, uc = {}, {}, {}, {}
    put(sw, "Microsoft\\Windows\\CurrentVersion\\Run")
    put(sw, "Microsoft\\Windows\\CurrentVersion\\Uninstall")
    put(sw, "Classes\\.txt", {"": s("txtfile")})
    put(sw, "Microsoft\\Windows\\CurrentVersion", {"ChurnCounter": (REG_DWORD, (7 if corpus else 3).to_bytes(4, "little"))})
    if x64:
        put(sw, "WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run")
        put(sw, "WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall")
        put(sw, "Classes\\WOW6432Node\\CLSID")
    put(sy, "Select", {"Current": (REG_DWORD, b"\1\0\0\0")})
    put(sy, "ControlSet001\\Control\\Session Manager\\Environment", {"Path": s("%SystemRoot%\\system32" + (
        f";{pf}\\x2x Corpus" if corpus else ""), REG_EXPAND_SZ)})
    put(sy, "ControlSet001\\Services\\Tcpip\\Parameters", {"Hostname": s("VM")})
    put(nt, "Software\\Microsoft\\Notepad", {"fWrap": (REG_DWORD, b"\0\0\0\0")})
    put(uc, "Local Settings\\Software")
    if corpus:
        put(sw, f"{wow}x2x Corpus", {"InstallDir": s(f"{pf}\\x2x Corpus\\"),
                                     "ShortExe": s(f"{pfs}\\X2XCOR~1\\x2xcorpus32.exe")})
        put(sw, f"{wow}Microsoft\\Windows\\CurrentVersion\\Uninstall\\X2XCorpus",
            {"UninstallString": s(f'"{pf}\\x2x Corpus\\x2xcorpus32.exe" --uninstall')})
        put(sw, f"{wow}Microsoft\\Windows\\CurrentVersion\\Run", {"X2XCorpus": s(f'"{pf}\\x2x Corpus\\x2xcorpus32.exe"')})
        put(sw, f"{cwow}CLSID\\{CLSID}\\InprocServer32", {"": s(f"{pf}\\x2x Corpus\\x2xcorpus32.dll"),
                                                         "ThreadingModel": s("Apartment")})
        put(sy, "ControlSet001\\Services\\X2XCorpusSvc", {"Type": (REG_DWORD, b"\x10\0\0\0"),
                                                         "ImagePath": s(f'"{pf}\\x2x Corpus\\x2xcorpus32.exe" --service', REG_EXPAND_SZ)})
        put(nt, "Software\\x2x Corpus", {"LastFile": s(f"{pf}\\x2x Corpus\\sample.x2xc")})
    for path, values in (extra or {}).items():
        put(sw, path, values)
    for fname, spec in (("SOFTWARE", sw), ("SYSTEM", sy), (f"HKU_{SID}", nt), (f"HKU_{SID}_Classes", uc)):
        (d / "hives/saved" / fname).write_bytes(write_hive(from_dict("ROOT", spec, timestamp=TS), timestamp=TS))
    man = [{"p": "Program Files", "t": "d", "sn": "PROGRA~1"}]
    if x64:
        man.append({"p": "Program Files (x86)", "t": "d", "sn": "PROGRA~2"})
    if corpus:
        man += [{"p": pf[3:] + "\\x2x Corpus", "t": "d", "sn": "X2XCOR~1"},
                {"p": pf[3:] + "\\x2x Corpus\\x2xcorpus32.exe", "t": "f", "s": 1}]
    (d / "manifest.jsonl.gz").write_bytes(gzip.compress("\n".join(json.dumps(r) for r in man).encode()))
    return str(d)


def args(tmp_path, extra=None):
    return ["--golden-clean", fixture(tmp_path, "gc", False, False), "--golden-corpus", fixture(tmp_path, "gk", False, True),
            "--oracle-clean", fixture(tmp_path, "oc", True, False), "--oracle-corpus", fixture(tmp_path, "ok", True, True, extra),
            "--out", str(tmp_path / "out")]


def test_x2x_build_matches_synthetic_oracle(tmp_path, capsys):
    rc = od.main(args(tmp_path))
    out = capsys.readouterr().out
    assert rc == 0, out
    doc = json.loads((tmp_path / "out/oracle-diff.json").read_text())
    sw = doc["hives"]["software"]
    assert sw["corpus"]["matched"] >= 10 and sw["other"]["missing"] == 1        # ChurnCounter: noise, counted only
    assert doc["hives"]["system"]["corpus"]["matched"] >= 3
    assert doc["hives"]["ntuser"]["corpus"]["matched"] == 2
    assert "corpus differences: 0" in out
    for h in ("software", "system", "ntuser", "usrclass"):
        assert (tmp_path / f"out/build-{h}.json").exists()


def test_reports_what_the_oracle_did_and_x2x_did_not(tmp_path, capsys):
    extra = {"WOW6432Node\\x2x Corpus": {"OnlyOnX64": s("written by the installer on x64 only")}}
    rc = od.main(args(tmp_path, extra))
    out = capsys.readouterr().out
    assert rc == 1, out
    missing = json.loads((tmp_path / "out/oracle-diff.json").read_text())["hives"]["software"]["corpus"]["missing"]
    assert missing == [{"op": "value_added", "key": "WOW6432Node\\x2x Corpus", "value": "OnlyOnX64",
                        "after": "REG_SZ:written by the installer on x64 only"}]
