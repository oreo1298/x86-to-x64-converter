"""M4 offline stage: journal, volumes, executor and rollback on a real directory tree.

The synthetic x86 volume (tests/synth.py) is planned against a real WIM (wimlib), then
converted in place by the executor with wimlib applying the image, and rolled back.
Rollback must restore every original entry byte for byte.
"""
import hashlib
import json
import os
import shutil

import pytest

from tests import synth
from tests.unit.test_plan import FREE, image_wim
from x2x.assess.run import assess
from x2x.core.srcview import SourceView
from x2x.hive.regf import Hive
from x2x.plan.files import ViewListing
from x2x.plan.inputs import load_image
from x2x.plan.plan import PlanInputs, make_plan
from x2x.stage import journal as jmod
from x2x.stage.executor import JOURNAL, SEALED, Executor, MemoryJournal, StageError, dry_run, wimlib_applier
from x2x.stage.volume import LocalVolume, VirtualVolume, VolumeError

pytestmark = pytest.mark.skipif(shutil.which("wimlib-imagex") is None, reason="wimlib-imagex not installed")


@pytest.fixture(scope="module")
def planned(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("stage")
    vol = synth.build_tree(tmp / "vol")
    wim = image_wim(tmp)
    view = SourceView(str(vol))
    doc = assess(view, image_path=wim, image_index=1, extra_facts=FREE, scan_16bit=False)
    listing, isw, isy = load_image(wim, 1)
    image = {"path": wim, "index": 1, "name": "Windows 10 Pro", "edition": "Professional", "build": 19045, "arch": "amd64"}
    plan = make_plan(PlanInputs(view, doc, image, listing, isw, isy))
    return vol, plan, listing, doc


OS_FILES = {"pagefile.sys", "hiberfil.sys", "swapfile.sys"}   # deleted, re-created by Windows at boot (D-015)


def _snapshot(root) -> dict:
    """Every original entry: relative path -> digest (files) or 'dir'."""
    out = {}
    for base, dirs, files in os.walk(root):
        rel = os.path.relpath(base, root)
        if rel.split(os.sep)[0] == "$X2X":
            dirs[:] = []
            continue
        for d in dirs:
            if rel == "." and d == "$X2X":                 # stays after rollback: the journal is the record
                continue
            out[os.path.normpath(os.path.join(rel, d))] = "dir"
        for f in files:
            if rel == "." and f.lower() in OS_FILES:
                continue
            with open(os.path.join(base, f), "rb") as fh:
                out[os.path.normpath(os.path.join(rel, f))] = hashlib.sha256(fh.read()).hexdigest()
    return out


def _executor(root, plan, doc, **kw):
    vol = LocalVolume(str(root))
    state = {"plan.json": plan.canonical(), "plan.sha256": (plan.sha256() + "\n").encode(),
             "assessment.json": json.dumps(doc, sort_keys=True).encode()}
    return Executor(plan.doc, plan.sha256(), vol, hives=plan.hives, state_files=state,
                    payload={"firstboot.cmd": b"@echo x2x first boot\r\n"}, applier=wimlib_applier(),
                    strict_short_names=False, **kw)


@pytest.fixture
def work(planned, tmp_path):
    vol, plan, listing, doc = planned
    root = tmp_path / "C"
    shutil.copytree(vol, root, symlinks=True)
    return root, plan, doc


def test_dry_run_replays_the_whole_plan(planned):
    vol, plan, listing, doc = planned
    res = dry_run(plan.doc, plan.sha256(), ViewListing(SourceView(str(vol))), listing, hives=plan.hives)
    assert res["status"] == "sealed" and res["ran"] == len(plan.doc["ops"]) and res["changes"] > 0


def test_convert_then_rollback_restores_every_byte(work):
    root, plan, doc = work
    before = _snapshot(root)
    res = _executor(root, plan, doc).run()
    assert res["status"] == "sealed", res
    v = LocalVolume(str(root))
    assert v.exists(SEALED)
    # the new system: image laid down, our hives in place (hash = plan), original kept aside
    for op in plan.doc["ops"]:
        if op["op"] == "write_hive":
            assert v.digest(op["path"]) == op["sha256"]
    assert v.is_dir("$X2X\\preserved\\Windows\\System32\\config")
    sw = Hive(v.read_bytes("Windows\\System32\\config\\SOFTWARE"))
    assert sw.key("Microsoft\\Windows\\CurrentVersion\\Setup\\State") is not None
    assert v.read_bytes("Windows\\Setup\\State\\State.ini").startswith(b"[State]")
    assert v.read_bytes("$X2X\\state\\firstboot\\firstboot.cmd")
    carried = [op for op in plan.doc["ops"] if op["phase"] == "carry"]
    assert carried and all(v.exists(op["to"]) for op in carried)
    ev = jmod.read(v.path(JOURNAL))
    assert ev[-1]["event"] == "sealed" and jmod.state(ev).sealed

    # running again is a no-op
    assert _executor(root, plan, doc).run()["status"] == "already_converted"

    rb = _executor(root, plan, doc).rollback()
    assert rb["status"] == "rolled_back"
    assert _snapshot(root) == before
    assert not v.exists(SEALED) and v.exists(JOURNAL)              # the journal stays as the record


def test_resume_after_a_crash_inside_an_op(work):
    root, plan, doc = work
    copies = [op for op in plan.doc["ops"] if op["op"] == "copy" and op["phase"] == "carry"]
    assert copies, "the synthetic plan should carry something by copy"
    target = copies[0]
    prev = plan.doc["ops"][int(target["id"]) - 2]["id"]
    assert _executor(root, plan, doc).run(stop_after=prev)["status"] == "stopped"
    # simulate a crash mid-copy: begin journaled, half a file written
    v = LocalVolume(str(root))
    j = jmod.Journal(v.path(JOURNAL))
    j.record("begin", target["id"], op="copy")
    j.close()
    v.makedirs(target["to"].rpartition("\\")[0])
    v.write_bytes(target["to"], b"partial")
    res = _executor(root, plan, doc).run()
    assert res["status"] == "sealed"
    assert v.digest(target["to"]) == v.digest(target["from"])
    # a torn last journal line (power loss during a write) is ignored
    with open(v.path(JOURNAL), "ab") as f:
        f.write(b'{"event": "undo_beg')
    assert jmod.state(jmod.read(v.path(JOURNAL))).sealed


def test_rollback_from_the_middle(work):
    root, plan, doc = work
    before = _snapshot(root)
    apply_id = next(op["id"] for op in plan.doc["ops"] if op["op"] == "apply_image")
    first_carry = next(op["id"] for op in plan.doc["ops"] if op["phase"] == "carry")
    assert _executor(root, plan, doc).run(stop_after=first_carry)["status"] == "stopped"
    assert LocalVolume(str(root)).exists("$X2X\\preserved\\Windows")
    _executor(root, plan, doc).rollback()
    assert _snapshot(root) == before
    assert int(apply_id) < int(first_carry)


def test_hive_hash_mismatch_refuses_before_touching_anything(work):
    root, plan, doc = work
    before = _snapshot(root)
    ex = _executor(root, plan, doc)
    name = next(iter(plan.hives))
    ex.hives = {**plan.hives, name: plan.hives[name] + b"\0"}
    with pytest.raises(StageError, match="changed since planning"):
        ex.run()
    assert _snapshot(root) == before and not (root / "$X2X").exists()


def test_existing_target_is_never_overwritten(work):
    root, plan, doc = work
    first_carry = next(op for op in plan.doc["ops"] if op["phase"] == "carry")
    _executor(root, plan, doc).run(stop_after=plan.doc["ops"][int(first_carry["id"]) - 2]["id"])
    v = LocalVolume(str(root))
    v.makedirs(first_carry["to"].rpartition("\\")[0])
    if first_carry.get("kind") == "dir":
        v.mkdir(first_carry["to"])
    else:
        v.write_bytes(first_carry["to"], b"someone else's")
    with pytest.raises(StageError, match="nothing is ever overwritten"):
        _executor(root, plan, doc).run()
    assert not jmod.state(jmod.read(v.path(JOURNAL))).sealed


def test_journal_of_another_plan_is_refused(work):
    root, plan, doc = work
    _executor(root, plan, doc).run(stop_after="00003")
    ex = _executor(root, plan, doc)
    ex.sha = "0" * 64
    with pytest.raises(StageError, match="different plan"):
        ex.run()


def test_volume_guards(tmp_path):
    (tmp_path / "$X2X" / "preserved" / "Windows").mkdir(parents=True)
    (tmp_path / "a").write_bytes(b"1")
    v = LocalVolume(str(tmp_path))
    for bad in ("", "$X2X\\preserved", "$x2x\\PRESERVED\\Windows"):
        with pytest.raises(VolumeError):
            v.remove(bad)
    with pytest.raises(VolumeError, match="never overwritten"):
        v.write_bytes("A", b"2")                       # case-insensitive, like NTFS
    with pytest.raises(VolumeError, match="never overwritten"):
        v.rename("a", "$X2X")
    assert v.read_bytes("A") == b"1"


def test_virtual_volume_short_names_and_renames():
    vv = VirtualVolume(None)
    vv.mkdir("Program Files")
    vv.set_short_name("Program Files", "PROGRA~1")
    vv.mkdir("X")
    vv.rename("Program Files", "X\\Program Files")
    assert vv.get_short_name("X\\Program Files") is None          # like ntfs-3g (D-005)
    vv.mkdir("Program Files (x86)")
    vv.set_short_name("Program Files (x86)", "PROGRA~1")
    vv.mkdir("Program Data")
    with pytest.raises(VolumeError, match="taken"):
        vv.set_short_name("Program Data", "progra~1")


def test_memory_journal_state():
    j = MemoryJournal()
    j.record("start", plan_sha256="a")
    j.record("begin", "00001")
    j.record("done", "00001")
    j.record("begin", "00002")
    st = jmod.state(j.events)
    assert st.in_flight == ["00002"] and st.applied == ["00001", "00002"]
    j.record("undo_begin", "00002")
    j.record("undo_done", "00002")
    j.record("begin", "00002")                         # re-run after the undo: applied again
    assert jmod.state(j.events).applied == ["00001", "00002"]


def test_cli_convert_and_rollback_gates(planned, work, tmp_path, monkeypatch, capsys):
    """convert: dry run unless --execute; refuses a plan that no longer matches, missing evidence,
    and (until the first-boot payload exists) any real write. rollback: lists the journal."""
    from x2x import cli
    import x2x.assess.run as run_mod
    real = run_mod.assess
    monkeypatch.setattr(run_mod, "assess", lambda *a, **k: real(*a, **{**k, "extra_facts": FREE}))
    vol, plan, listing, doc = planned
    wim = plan.doc["target_image"]["path"]
    out = tmp_path / "out"
    args = ["--root", str(vol), "--image", wim, "--index", "1"]
    assert cli.main(["plan", *args, "--out", str(out), "--quiet"]) == 0
    before = _snapshot(vol)

    assert cli.main(["convert", *args, "--plan", str(out)]) == 0
    assert "Nothing was written" in capsys.readouterr().out

    tampered = tmp_path / "tampered.json"
    tampered.write_bytes((out / "plan.json").read_bytes() + b" ")
    assert cli.main(["convert", *args, "--plan", str(tampered)]) == 2
    assert "different plan" in capsys.readouterr().err

    assert cli.main(["convert", *args, "--plan", str(out), "--execute"]) == 2
    assert "--backup-verified" in capsys.readouterr().err
    assert cli.main(["convert", *args, "--plan", str(out), "--execute", "--backup-verified", "test VM snapshot clean"]) == 3
    assert "first-boot payload" in capsys.readouterr().err
    assert _snapshot(vol) == before and not (vol / "$X2X").exists()

    # rollback (dry run) on a volume the executor converted
    root, wplan, wdoc = work
    _executor(root, wplan, wdoc).run()
    assert cli.main(["rollback", "--root", str(root)]) == 0
    text = capsys.readouterr().out
    assert "conversion was sealed" in text and "Nothing was changed" not in text and "dry run: nothing was changed" in text
    assert LocalVolume(str(root)).exists(SEALED)
