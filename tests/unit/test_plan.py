"""plan.json end to end: synthetic x86 volume (tests/synth.py) + a real WIM captured with wimlib."""
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from tests import synth
from x2x import cli
from x2x.assess.run import assess
from x2x.core.srcview import SourceView
from x2x.hive.regf import Hive, write_hive
from x2x.hive.tree import from_dict
from x2x.hive.values import get
from x2x.plan.inputs import load_image
from x2x.plan.plan import PHASES, PlanInputs, PlanRefused, make_plan, render_dry_run

pytestmark = pytest.mark.skipif(shutil.which("wimlib-imagex") is None, reason="wimlib-imagex not installed")
FREE = {"volume": {"free_bytes": 64 << 30}}


def _w(root: Path, rel: str, data: bytes):
    p = root.joinpath(*rel.split("\\"))
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(data)


def image_wim(tmp: Path) -> str:
    root = tmp / "img"
    sw = {"keys": {"Microsoft": {"keys": {
        "Windows NT": {"keys": {"CurrentVersion": {"values": {"ProductName": synth.sz("Windows 10 Pro"),
                                                              "EditionID": synth.sz("Professional")}}}},
        "Windows": {"keys": {"CurrentVersion": {"keys": {"Setup": {"keys": {"State": {"values": {
            "ImageState": synth.sz("IMAGE_STATE_GENERALIZE_RESEAL_TO_OOBE")}}}}}}}}}},
        "WOW6432Node": {"keys": {"Microsoft": {"keys": {"Windows": {"keys": {"CurrentVersion": {}}}}}}},
        "Classes": {"keys": {"WOW6432Node": {"keys": {"CLSID": {}}}}}}}
    sy = synth.system_spec(arch="AMD64")
    sy["keys"]["Setup"] = {"values": {"CmdLine": synth.sz("oobe\\windeploy.exe"), "SetupType": synth.dw(0),
                                      "SystemSetupInProgress": synth.dw(1), "OOBEInProgress": synth.dw(1)}}
    ts = synth.TS
    _w(root, "Windows\\System32\\config\\SOFTWARE", write_hive(from_dict("ROOT", sw, timestamp=ts), timestamp=ts))
    _w(root, "Windows\\System32\\config\\SYSTEM", write_hive(from_dict("ROOT", sy, timestamp=ts), timestamp=ts))
    for rel in ("Windows\\System32\\config\\SAM", "Windows\\System32\\config\\SECURITY", "Windows\\System32\\shell32.dll",
                "Windows\\SysWOW64\\shell32.dll", "Windows\\explorer.exe", "Windows\\Boot\\PCAT\\bootmgr",
                "Windows\\Setup\\State\\State.ini", "Program Files\\Internet Explorer\\iexplore.exe",
                "Program Files (x86)\\Internet Explorer\\iexplore.exe", "Program Files (x86)\\Common Files\\System\\x",
                "ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\x.lnk", "Users\\Public\\desktop.ini",
                "Users\\Default\\NTUSER.DAT"):
        _w(root, rel, b"img")
    wim = str(tmp / "install.wim")
    subprocess.run(["wimlib-imagex", "capture", str(root), wim, "Windows 10 Pro", "--no-acls"], check=True, capture_output=True)
    props = {"WINDOWS/ARCH": "9", "WINDOWS/EDITIONID": "Professional", "WINDOWS/VERSION/BUILD": "19045",
             "WINDOWS/VERSION/SPBUILD": "5131", "WINDOWS/INSTALLATIONTYPE": "Client"}
    args = [x for k, v in props.items() for x in ("--image-property", f"{k}={v}")]
    subprocess.run(["wimlib-imagex", "info", wim, "1", *args], check=True, capture_output=True)
    return wim


@pytest.fixture(scope="module")
def setup(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("plan")
    vol = synth.build_tree(tmp / "vol")
    wim = image_wim(tmp)
    return vol, wim


def plan_for(vol, wim, **kw):
    view = SourceView(str(vol))
    doc = assess(view, image_path=wim, image_index=1, extra_facts=FREE, scan_16bit=False, **kw)
    listing, isw, isy = load_image(wim, 1)
    image = {"path": wim, "index": 1, "name": "Windows 10 Pro", "edition": "Professional", "build": 19045, "arch": "amd64"}
    return make_plan(PlanInputs(view, doc, image, listing, isw, isy)), doc


def test_plan_end_to_end(setup):
    vol, wim = setup
    plan, doc = plan_for(vol, wim)
    d = plan.doc
    assert doc["verdict"] != "blocked" and d["schema"] == "x2x.plan"
    phases = [op["phase"] for op in d["ops"]]
    assert phases == sorted(phases, key=PHASES.index)                      # ops are in phase order
    carries = {c["src"]: c for c in d["files"]["carries"]}
    assert carries["Program Files\\Acme"]["dst"] == "Program Files (x86)\\Acme"
    assert carries["Program Files\\Acme"]["how"] == "rename"
    assert carries["Users\\alice"]["how"] == "rename"
    assert carries["Windows\\System32\\acmecp.dll"] == {**carries["Windows\\System32\\acmecp.dll"],
                                                        "dst": "Windows\\SysWOW64\\acmecp.dll", "how": "copy"}
    assert "Windows\\System32\\shell32.dll" not in carries                  # the image has it
    assert d["files"]["moved_aside"] == ["Program Files", "ProgramData", "Users", "Windows"]
    assert "DOSGAMES" not in d["files"]["moved_aside"]                       # untouched by the image: stays

    names = sorted(plan.hives)
    assert names == ["SOFTWARE", "SYSTEM", f"ntuser:{synth.ALICE}"]
    import hashlib
    for n in names:
        assert d["hives"][n]["sha256"] == hashlib.sha256(plan.hives[n]).hexdigest()
    sy = Hive(plan.hives["SYSTEM"])
    assert get(sy.key("Setup"), "CmdLine") == 'cmd.exe /c "C:\\$X2X\\state\\firstboot\\firstboot.cmd"'
    assert get(sy.key("ControlSet001\\Control\\ComputerName\\ComputerName"), "ComputerName") == "X2X-GOLDEN"
    sw = Hive(plan.hives["SOFTWARE"])
    assert get(sw.key("Microsoft\\Windows\\CurrentVersion\\Setup\\State"), "ImageState") == "IMAGE_STATE_COMPLETE"
    blob = plan.hives["SOFTWARE"].decode("utf-16-le", "ignore")
    assert "Program Files (x86)\\Acme" in blob

    ops = {(o["op"], o.get("path") or o.get("to")) for o in d["ops"]}
    assert ("write_hive", "Windows\\System32\\config\\SOFTWARE") in ops
    assert ("copy", "Windows\\System32\\config\\SAM") in ops
    assert ("rename", "Users\\alice\\NTUSER.DAT.x2x-x86") in ops
    assert ("write_hive", "Users\\alice\\NTUSER.DAT") in ops
    assert ("rename", "$X2X\\image-set-aside\\Windows\\System32\\config\\SOFTWARE") in ops
    assert ("rename", "$X2X\\image-set-aside\\Windows\\Setup\\State\\State.ini") in ops
    for o in d["ops"]:
        assert "undo" in o and o["id"]
    text = render_dry_run(plan)
    assert "== carry" in text and "Program Files (x86)\\Acme" in text


def test_plan_is_deterministic(setup):
    vol, wim = setup
    a, _ = plan_for(vol, wim)
    b, _ = plan_for(vol, wim)
    assert a.sha256() == b.sha256() and a.hives == b.hives


def test_refuses_a_blocked_assessment(tmp_path):
    vol = synth.build_tree(tmp_path / "vol", hibernated=True)
    wim = image_wim(tmp_path)
    with pytest.raises(PlanRefused) as e:
        plan_for(vol, wim)
    assert any("hibern" in r.lower() for r in e.value.reasons)


def test_cli_plan_writes_out_dir(setup, tmp_path, monkeypatch, capsys):
    vol, wim = setup
    import x2x.assess.run as run_mod
    real = run_mod.assess
    monkeypatch.setattr(run_mod, "assess", lambda *a, **k: real(*a, **{**k, "extra_facts": FREE}))
    out = tmp_path / "out"
    rc = cli.main(["plan", "--root", str(vol), "--image", wim, "--out", str(out), "--dry-run", "--keep-hives"])
    cap = capsys.readouterr()
    text = cap.out
    assert "using image index 1 (Professional)" in cap.err
    assert rc == 0, text
    assert "== hives" in text
    doc = json.loads((out / "plan.json").read_text(encoding="utf-8"))
    sha = (out / "plan.sha256").read_text().split()[0]
    import hashlib
    assert hashlib.sha256((out / "plan.json").read_bytes()).hexdigest() == sha
    assert doc["summary"]["hives_built"] == 3
    assert sorted(p.name for p in (out / "hives").iterdir()) == ["SOFTWARE.hiv", "SYSTEM.hiv", f"ntuser_{synth.ALICE}.hiv"]


def test_pick_index_by_edition(setup, tmp_path):
    from x2x.plan.inputs import pick_index
    _, wim = setup
    w = tmp_path / "multi.wim"
    shutil.copy(wim, w)
    src = tmp_path / "home"
    src.mkdir()
    (src / "x").write_bytes(b"1")
    subprocess.run(["wimlib-imagex", "append", str(src), str(w), "Windows 10 Home", "--no-acls"], check=True, capture_output=True)
    subprocess.run(["wimlib-imagex", "info", str(w), "2", "--image-property", "WINDOWS/ARCH=9",
                    "--image-property", "WINDOWS/EDITIONID=Core"], check=True, capture_output=True)
    assert pick_index(str(w), "Professional") == 1 and pick_index(str(w), "core") == 2
    with pytest.raises(ValueError, match="no amd64 image with edition 'Education'"):
        pick_index(str(w), "Education")


def test_assess_picks_the_source_edition_from_a_multi_edition_image(setup, tmp_path):
    """Consumer ISOs put Home first: without --index, assess must check the Pro image, not index 1."""
    vol, wim = setup
    home = tmp_path / "home"
    home.mkdir()
    (home / "x").write_bytes(b"1")
    w = str(tmp_path / "multi.wim")
    subprocess.run(["wimlib-imagex", "capture", str(home), w, "Windows 10 Home", "--no-acls"], check=True, capture_output=True)
    subprocess.run(["wimlib-imagex", "info", w, "1", "--image-property", "WINDOWS/ARCH=9",
                    "--image-property", "WINDOWS/EDITIONID=Core"], check=True, capture_output=True)
    subprocess.run(["wimlib-imagex", "export", wim, "1", w], check=True, capture_output=True)
    doc = assess(SourceView(str(vol)), image_path=w, extra_facts=FREE, scan_16bit=False)
    assert doc["target"]["index"] == 2 and doc["target"]["edition"] == "Professional"
    assert "scope.edition_mismatch" not in {c["id"] for c in doc["checks"] if c["status"] == "fail"}
    assert any("target image index 2" in n for n in doc["notes"])
