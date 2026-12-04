"""x2x: convert 32-bit Windows 10 to 64-bit in place.

Pipeline: assess -> plan -> (dry-run) -> offline stage -> first-boot -> verify
-> finalize | rollback. Dry-run is the default everywhere; writing to a disk
needs --execute plus --backup-verified.
"""
from __future__ import annotations

import argparse
import datetime as _dt
import json
import os
import sys

from x2x import __version__

EXIT_OK, EXIT_ERROR, EXIT_BLOCKED, EXIT_NOT_YET = 0, 1, 2, 3


def _not_yet(name: str):
    def run(args: argparse.Namespace) -> int:
        print(f"x2x {name}: not implemented yet (see STATUS.md)", file=sys.stderr)
        return EXIT_NOT_YET
    return run


def _write(path: str, text: str) -> None:
    d = os.path.dirname(os.path.abspath(path))
    os.makedirs(d, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)


def cmd_assess(a: argparse.Namespace) -> int:
    from x2x.assess.run import assess
    from x2x.core.srcview import SourceView
    from x2x.report.render import render_html, render_text
    when = _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if a.timestamp else None
    common = dict(image_path=a.image, image_index=a.index, scan_16bit=not a.no_16bit_scan, drivers_supplied=a.driver or [],
                  generated_at=when)
    if a.live:
        from x2x.backends.windows.live import LiveError, collect_live_inputs, live_volume_checks
        try:
            li = collect_live_inputs()
        except LiveError as e:
            print(f"x2x assess: {e}", file=sys.stderr)
            return EXIT_ERROR
        try:
            doc = assess(li.view, device_path=li.device_path, runtime_cpu=li.runtime_cpu, same_machine=True,
                         hive_overrides=li.hive_overrides, mode="live", extra_facts=li.extra_facts,
                         extra_checks=live_volume_checks(li.extra_facts), extra_notes=li.notes, **common)
        finally:
            li.cleanup()
    else:
        if not a.root:
            print("x2x assess: give --root <mounted Windows volume> (or --live on the PC itself)", file=sys.stderr)
            return EXIT_ERROR
        if not os.path.isdir(a.root):
            print(f"x2x assess: {a.root} is not a directory", file=sys.stderr)
            return EXIT_ERROR
        sysp = SourceView(a.system_partition) if a.system_partition else None
        doc = assess(SourceView(a.root), device_path=a.device, system_partition=sysp, **common)
    if a.json:
        _write(a.json, json.dumps(doc, indent=1, sort_keys=True, ensure_ascii=False) + "\n")
    if a.html:
        _write(a.html, render_html(doc))
    if not a.quiet:
        sys.stdout.write(render_text(doc))
    return EXIT_BLOCKED if doc["verdict"] == "blocked" else EXIT_OK


def _plan(a: argparse.Namespace, prog: str = "x2x plan"):
    """Assess, plan and replay in memory. Returns (exit code, context or None). Writes nothing."""
    from x2x.assess.run import assess
    from x2x.core.srcview import SourceView
    from x2x.core.wimtool import WimError
    from x2x.plan.inputs import load_baseline, load_image
    from x2x.plan.plan import PlanInputs, PlanRefused, make_plan
    if not os.path.isdir(a.root):
        print(f"{prog}: {a.root} is not a directory", file=sys.stderr)
        return EXIT_ERROR, None
    view = SourceView(a.root)
    sysp = SourceView(a.system_partition) if a.system_partition else None
    if a.index is None:
        from x2x.assess.collect import HiveSet
        from x2x.hive.values import get
        from x2x.plan.inputs import pick_index
        sw = HiveSet(view).open("Windows\\System32\\config\\SOFTWARE")
        edition = get(sw.key("Microsoft\\Windows NT\\CurrentVersion"), "EditionID") if sw is not None else None
        try:
            a.index = pick_index(a.image, edition or "")
        except (OSError, ValueError) as e:
            print(f"{prog}: {e}", file=sys.stderr)
            return EXIT_ERROR, None
        print(f"{prog}: using image index {a.index} ({edition})", file=sys.stderr)
    doc = assess(view, device_path=a.device, system_partition=sysp, image_path=a.image, image_index=a.index,
                 drivers_supplied=a.driver or [], scan_16bit=False)
    if doc["verdict"] == "blocked":
        print(f"{prog}: refused, the assessment is BLOCKED:", file=sys.stderr)
        for c in doc["checks"]:
            if c["status"] == "fail":
                print(f"  - {c['id']}: {c['message']}", file=sys.stderr)
        return EXIT_BLOCKED, None
    try:
        listing, isw, isy = load_image(a.image, a.index)
        bl = load_baseline(a.baseline) if a.baseline else (None, None, None)
    except (WimError, OSError) as e:
        print(f"{prog}: {e}", file=sys.stderr)
        return EXIT_ERROR, None
    tgt = doc.get("target") or {}
    image = {"path": os.path.abspath(a.image), "index": a.index, "name": tgt.get("name"),
             "edition": tgt.get("edition"), "build": tgt.get("build"), "arch": tgt.get("arch")}
    try:
        plan = make_plan(PlanInputs(view, doc, image, listing, isw, isy, bl[0], bl[1], bl[2]))
    except PlanRefused as e:
        print(f"{prog}: refused:", file=sys.stderr)
        for r in e.reasons:
            print(f"  - {r}", file=sys.stderr)
        return EXIT_BLOCKED, None
    # Replay every op on an in-memory copy of the volume (the M4 executor, VirtualVolume):
    # a plan whose preconditions don't hold all the way through is reported, never executed.
    from x2x.plan.files import ViewListing
    from x2x.stage.executor import StageError, dry_run
    from x2x.stage.volume import VolumeError
    replay_error = None
    try:
        replay = dry_run(plan.doc, plan.sha256(), ViewListing(view), listing, hives=plan.hives,
                         system_listing=ViewListing(sysp) if sysp is not None else None)
    except (StageError, VolumeError) as e:
        replay_error = str(e)
    return EXIT_OK, {"plan": plan, "doc": doc, "view": view, "sysp": sysp, "listing": listing,
                     "replay": None if replay_error else replay, "replay_error": replay_error}


def cmd_plan(a: argparse.Namespace) -> int:
    """Assess, then decide every operation; write plan.json (+ the built hives). Never writes to the source."""
    from x2x.plan.plan import render_dry_run
    rc, ctx = _plan(a)
    if ctx is None:
        return rc
    plan, doc, replay, replay_error = ctx["plan"], ctx["doc"], ctx["replay"], ctx["replay_error"]
    if a.out:
        os.makedirs(a.out, exist_ok=True)
        with open(os.path.join(a.out, "plan.json"), "wb") as f:
            f.write(plan.canonical())
        _write(os.path.join(a.out, "plan.sha256"), f"{plan.sha256()}  plan.json\n")
        _write(os.path.join(a.out, "assessment.json"), json.dumps(doc, indent=1, sort_keys=True, ensure_ascii=False) + "\n")
        if a.keep_hives:
            os.makedirs(os.path.join(a.out, "hives"), exist_ok=True)
        for name, data in (plan.hives.items() if a.keep_hives else ()):
            with open(os.path.join(a.out, "hives", name.replace(":", "_") + ".hiv"), "wb") as f:
                f.write(data)
    if a.dry_run or not a.quiet:
        sys.stdout.write(render_dry_run(plan) if a.dry_run else
                         f"plan: {plan.doc['summary']['ops']} operations, sha256 {plan.sha256()}"
                         + (f" -> {a.out}" if a.out else " (not written: give --out DIR)") + "\n")
    if replay_error:
        print(f"x2x plan: the replay on an in-memory copy of the volume FAILED: {replay_error}", file=sys.stderr)
        return EXIT_ERROR
    if not a.quiet:
        print(f"replay: all {replay['ran']} operations run cleanly on an in-memory copy of the volume")
    return EXIT_OK


def _backup_ok(a: argparse.Namespace, prog: str) -> bool:
    ev = (a.backup_verified or "").strip()
    if len(ev) < 8:
        print(f"{prog}: --execute needs --backup-verified \"<evidence>\": what verified backup or image of this disk "
              "exists and how it was checked (e.g. 'Macrium image D:\\img\\pc.mrimg, verified 2026-12-04')",
              file=sys.stderr)
        return False
    return True


def cmd_convert(a: argparse.Namespace) -> int:
    """Re-plan, require the identical plan the operator reviewed, then run it (offline stage)."""
    import hashlib
    prog = "x2x convert"
    pj = os.path.join(a.plan, "plan.json") if os.path.isdir(a.plan) else a.plan
    try:
        with open(pj, "rb") as f:
            want = hashlib.sha256(f.read()).hexdigest()
    except OSError as e:
        print(f"{prog}: can't read the reviewed plan: {e}", file=sys.stderr)
        return EXIT_ERROR
    rc, ctx = _plan(a, prog)
    if ctx is None:
        return rc
    plan = ctx["plan"]
    if plan.sha256() != want:
        print(f"{prog}: refused: planning again gives a different plan ({plan.sha256()[:16]}…, reviewed "
              f"{want[:16]}…). The machine, the image or x2x changed since {pj} was made: run x2x plan "
              "again and review it (D-013).", file=sys.stderr)
        return EXIT_BLOCKED
    if ctx["replay_error"]:
        print(f"{prog}: the plan doesn't replay cleanly in memory: {ctx['replay_error']}", file=sys.stderr)
        return EXIT_ERROR
    if not a.execute:
        print(f"dry run: the reviewed plan ({want[:16]}…) still matches; all {ctx['replay']['ran']} operations run "
              "cleanly on an in-memory copy of the volume. Nothing was written. To convert, add --execute "
              "--backup-verified \"<evidence>\".")
        return EXIT_OK
    if not _backup_ok(a, prog):
        return EXIT_BLOCKED
    from x2x.stage.payload import payload_ready
    ready, why = payload_ready()
    if not ready:
        print(f"{prog}: refused: {why}", file=sys.stderr)
        return EXIT_NOT_YET
    print(f"{prog}: executing on real disks isn't wired yet (M4, see STATUS.md)", file=sys.stderr)
    return EXIT_NOT_YET


def cmd_rollback(a: argparse.Namespace) -> int:
    """Undo a conversion (or a stopped one) from the journal on the volume. Dry run unless --execute."""
    from x2x.stage import journal as jmod
    from x2x.stage.executor import JOURNAL, STATE
    prog = "x2x rollback"
    jp = os.path.join(a.root, *JOURNAL.split("\\"))
    pp = os.path.join(a.root, *STATE.split("\\"), "plan.json")
    if not os.path.isfile(jp) or not os.path.isfile(pp):
        print(f"{prog}: no x2x journal/plan under {a.root}: nothing to roll back", file=sys.stderr)
        return EXIT_ERROR
    try:
        st = jmod.state(jmod.read(jp))
        with open(pp, "rb") as f:
            plan = json.loads(f.read())
    except (OSError, ValueError, jmod.JournalError) as e:
        print(f"{prog}: {e}", file=sys.stderr)
        return EXIT_ERROR
    ops = {o["id"]: o for o in plan.get("ops", [])}
    todo = list(reversed(st.applied))
    print(f"{len(todo)} operation(s) to undo, newest first" + (" (conversion was sealed)" if st.sealed else ""))
    for i in todo:
        o = ops.get(i, {})
        print(f"  {i} {o.get('op', '?'):<22} undo: {(o.get('undo') or {}).get('op', '?')}")
    if not a.execute:
        print("dry run: nothing was changed. To roll back, add --execute --backup-verified \"<evidence>\".")
        return EXIT_OK
    if not _backup_ok(a, prog):
        return EXIT_BLOCKED
    if sys.platform != "win32":
        print(f"{prog}: executing needs the WinPE backend; the Linux (ntfs-3g) backend is M5", file=sys.stderr)
        return EXIT_NOT_YET
    import hashlib  # UNTESTED-ON-WINDOWS
    from x2x.backends.windows.volume import WindowsVolume
    from x2x.stage.executor import Executor, StageError
    with open(pp, "rb") as f:
        sha = hashlib.sha256(f.read()).hexdigest()
    vol = WindowsVolume(a.root)
    sysvol = WindowsVolume(a.system_partition) if a.system_partition else vol
    try:
        res = Executor(plan, sha, vol, sysvol, log=print).rollback()
    except StageError as e:
        print(f"{prog}: {e}", file=sys.stderr)
        return EXIT_ERROR
    print(f"rolled back: {res['undone']} operation(s) undone")
    return EXIT_OK


def _plan_args(sp: argparse.ArgumentParser) -> None:
    sp.add_argument("--root", required=True, help="mounted Windows volume (ntfs-3g mount point, WinPE drive letter)")
    sp.add_argument("--image", required=True, help="target x64 install.wim/esd")
    sp.add_argument("--index", type=int, help="image index (default: the amd64 image of the source's edition)")
    sp.add_argument("--device", help="raw disk or disk image holding the volume")
    sp.add_argument("--system-partition", help="mounted 'System Reserved' partition")
    sp.add_argument("--baseline", help="x86 baseline: collector fixture of a clean install of the same build/edition")
    sp.add_argument("--driver", action="append", help="x64 driver (.inf) for the boot storage controller; repeatable")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="x2x", description=__doc__.splitlines()[0])
    p.add_argument("--version", action="version", version=f"x2x {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)
    sa = sub.add_parser("assess", help="read-only: can this installation be converted, and what comes across?",
                        description="Read-only assessment. Exit code 0 = convertible (maybe with warnings), 2 = blocked, 1 = error.")
    src = sa.add_mutually_exclusive_group()
    src.add_argument("--root", help="mounted Windows volume (ntfs-3g mount point, WinPE drive letter, or a directory)")
    src.add_argument("--live", action="store_true", help="assess the running Windows (run elevated on the source PC)")
    sa.add_argument("--device", help="raw disk or disk image holding the volume (partitioning, BitLocker, dirty bit)")
    sa.add_argument("--system-partition", help="mounted 'System Reserved' partition (where the BCD lives)")
    sa.add_argument("--image", help="target install.wim/esd, to check edition/build/size now")
    sa.add_argument("--index", type=int, help="image index in --image (default: the amd64 image of the source's edition, else 1)")
    sa.add_argument("--driver", action="append", help="x64 driver (.inf) to supply for the boot storage controller; repeatable")
    sa.add_argument("--json", help="write the assessment JSON (schema x2x.assessment v1) here")
    sa.add_argument("--html", help="write the customer report (HTML) here")
    sa.add_argument("--no-16bit-scan", action="store_true", help="skip scanning program folders for 16-bit executables")
    sa.add_argument("--timestamp", action="store_true", help="record the generation time (off by default: reproducible output)")
    sa.add_argument("--quiet", action="store_true", help="don't print the text report")
    sa.set_defaults(func=cmd_assess)
    sp = sub.add_parser("plan", help="read-only: decide every operation of the conversion and write plan.json",
                        description="Assess, then plan the conversion against a target x64 image. Writes nothing to the "
                                    "source. Exit code 0 = planned, 2 = refused (blocked), 1 = error.")
    _plan_args(sp)
    sp.add_argument("--out", help="write plan.json, plan.sha256 and assessment.json here")
    sp.add_argument("--keep-hives", action="store_true", help="also write the built hives to <out>/hives (for inspection)")
    sp.add_argument("--dry-run", action="store_true", help="print every operation, phase by phase")
    sp.add_argument("--quiet", action="store_true", help="print nothing on success")
    sp.set_defaults(func=cmd_plan)
    sc = sub.add_parser("convert", help="run a reviewed plan: dry run unless --execute --backup-verified",
                        description="Plans again from the same inputs and refuses unless the result is byte-identical "
                                    "to the reviewed plan.json. Without --execute it only replays the plan in memory.")
    _plan_args(sc)
    sc.add_argument("--plan", required=True, help="the reviewed plan.json (or the --out directory of x2x plan)")
    sc.add_argument("--execute", action="store_true", help="write to the disk (needs --backup-verified)")
    sc.add_argument("--backup-verified", metavar="EVIDENCE", help="what verified backup/image of this disk exists")
    sc.set_defaults(func=cmd_convert)
    sr = sub.add_parser("rollback", help="undo a conversion from its journal: dry run unless --execute",
                        description="Reads $X2X\\state\\journal.jsonl and plan.json on the volume and undoes every "
                                    "applied operation, newest first. Possible until finalize.")
    sr.add_argument("--root", required=True, help="the converted Windows volume")
    sr.add_argument("--system-partition", help="mounted 'System Reserved' partition (bootmgr)")
    sr.add_argument("--execute", action="store_true", help="write to the disk (needs --backup-verified)")
    sr.add_argument("--backup-verified", metavar="EVIDENCE", help="what verified backup/image of this disk exists")
    sr.set_defaults(func=cmd_rollback)
    for name in ("verify", "finalize"):
        sp = sub.add_parser(name)
        sp.set_defaults(func=_not_yet(name))
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
