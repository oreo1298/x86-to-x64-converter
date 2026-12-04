"""The conversion plan (DESIGN §3): ordered, reversible operations as deterministic JSON.

`make_plan` decides everything up front: where every file goes (x2x/plan/files.py)
and what every new hive contains (software.py, system.py, userhive.py). Hives are
built now, and the plan records each one's SHA-256. `convert` rebuilds them from
the same inputs and refuses if a hash differs, because then the machine changed
after it was planned.

Each op has an id, a phase, its arguments and an `undo` record. The executor (M4)
journals begin/done per op, and rollback replays the undo records in reverse.
Paths are volume-relative to the Windows volume unless an op says otherwise.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Optional

from x2x import __version__
from x2x.assess.collect import HiveSet, control_set
from x2x.assess.inventory import build_env
from x2x.core.paths import to_volume_rel
from x2x.core.rewrite import ChainNames, PathRewriter, SourceNames, relocated_names
from x2x.hive.regf import REG_SZ, Hive, write_hive
from x2x.hive.values import enc_sz, get
from x2x.plan.files import PRESERVED, SET_ASIDE, FilePlan, FilePlanner, Listing, ListingNames, ViewListing
from x2x.plan.software import SoftwareBuild
from x2x.plan.system import SystemBuild
from x2x.plan.userhive import UserHiveBuild

STATE = "$X2X\\state"
CONFIG = "Windows\\System32\\config"
FIRSTBOOT_DIR = STATE + "\\firstboot"
HIVE_LOGS = (".LOG1", ".LOG2", ".LOG")
X86_SUFFIX = ".x2x-x86"
STATE_INI = "[State]\r\nImageState=IMAGE_STATE_COMPLETE\r\n"
PHASES = ("prepare", "move_aside", "apply_image", "set_aside", "carry", "dos_names", "hives", "boot", "firstboot", "seal")


class PlanRefused(Exception):
    def __init__(self, reasons: list[str]):
        super().__init__("; ".join(reasons))
        self.reasons = reasons


@dataclass
class PlanInputs:
    view: object                                   # SourceView of the Windows volume
    assessment: dict                               # assessment document (schema x2x.assessment v1)
    image: dict                                    # {"path", "index", ...} of the target image
    image_listing: Listing
    image_software: Hive
    image_system: Hive
    baseline_listing: Optional[Listing] = None
    baseline_software: Optional[Hive] = None
    baseline_system: Optional[Hive] = None
    drive: str = "C:"


@dataclass
class Plan:
    doc: dict
    hives: dict[str, bytes] = field(default_factory=dict)      # built hive bytes by name

    def canonical(self) -> bytes:
        return (json.dumps(self.doc, indent=1, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")

    def sha256(self) -> str:
        return hashlib.sha256(self.canonical()).hexdigest()


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


class _Ops:
    def __init__(self):
        self.ops: list[dict] = []

    def add(self, phase: str, op: str, undo: Optional[dict] = None, **args) -> dict:
        assert phase in PHASES, phase
        d = {"id": f"{len(self.ops) + 1:05d}", "phase": phase, "op": op, **args, "undo": undo or {"op": "none"}}
        self.ops.append(d)
        return d

    def rename(self, phase: str, src: str, dst: str, **extra) -> dict:
        return self.add(phase, "rename", {"op": "rename", "from": dst, "to": src}, **{"from": src, "to": dst}, **extra)

    def copy(self, phase: str, src: str, dst: str, **extra) -> dict:
        return self.add(phase, "copy", {"op": "delete_created", "path": dst}, **{"from": src, "to": dst}, **extra)


def make_plan(inp: PlanInputs) -> Plan:
    a = inp.assessment
    if a.get("verdict") == "blocked":
        raise PlanRefused([f"{c['id']}: {c.get('message', '')}" for c in a.get("checks", []) if c.get("status") == "fail"]
                          or ["the assessment verdict is 'blocked'"])
    view, drive = inp.view, inp.drive
    hs = HiveSet(view)
    software = hs.open(CONFIG + "\\SOFTWARE")
    system = hs.open(CONFIG + "\\SYSTEM")
    if software is None or system is None:
        raise PlanRefused(["the source SOFTWARE/SYSTEM hives can't be read"])
    cs = control_set(system)
    env = build_env(system, software, cs)

    # -- files --------------------------------------------------------------------
    src_listing = ViewListing(view)
    fp: FilePlan = FilePlanner(src_listing, inp.image_listing, baseline=inp.baseline_listing, drive=drive).run()
    relocs = fp.relocations()
    src_names = SourceNames(view, drive)
    rw = PathRewriter(relocs, env, src_names=src_names,
                      dst_names=ChainNames(relocated_names(relocs, src_names), ListingNames(inp.image_listing, drive)))
    carried = {c.src.lower(): c for c in fp.carries}

    # -- hives ----------------------------------------------------------------------
    warnings: list[str] = []
    hives: dict[str, bytes] = {}
    reports: dict[str, dict] = {}
    launcher = f'cmd.exe /c "{drive}\\{FIRSTBOOT_DIR}\\firstboot.cmd"'

    out, rep = SoftwareBuild(software.root, inp.image_software.root,
                             baseline_root=inp.baseline_software.root if inp.baseline_software else None,
                             rewriter=rw, timestamp=software.base.timestamp).run()
    state = out.ensure_path("Microsoft\\Windows\\CurrentVersion\\Setup\\State")
    state.set_value("ImageState", REG_SZ, enc_sz("IMAGE_STATE_COMPLETE"))          # D-011
    hives["SOFTWARE"] = write_hive(out, timestamp=software.base.timestamp, template=inp.image_software.base)
    reports["SOFTWARE"] = rep

    out, rep = SystemBuild(system.root, inp.image_system.root,
                           baseline_root=inp.baseline_system.root if inp.baseline_system else None,
                           rewriter=rw, timestamp=system.base.timestamp, launcher=launcher).run()
    hives["SYSTEM"] = write_hive(out, timestamp=system.base.timestamp, template=inp.image_system.base)
    reports["SYSTEM"] = rep

    users = []
    pl = software.key("Microsoft\\Windows NT\\CurrentVersion\\ProfileList")
    for k in sorted(pl.subkeys() if pl else [], key=lambda x: x.name):
        if not k.name.startswith("S-1-5-21-"):
            continue
        rel = to_volume_rel(env.expand(get(k, "ProfileImagePath") or ""), drive)
        if not rel:
            warnings.append(f"profile {k.name}: ProfileImagePath isn't on {drive}; its hives are left as they are")
            continue
        top = rel.split("\\", 1)[0].lower()
        moved = top in {m.lower() for m in fp.moved_aside}
        if moved and not any(rel.lower() == c or rel.lower().startswith(c + "\\") for c in carried):
            warnings.append(f"profile {k.name} ({rel}) isn't carried; its hives are left in preserved")
            continue
        for kind, leaf in (("ntuser", "NTUSER.DAT"), ("usrclass", "AppData\\Local\\Microsoft\\Windows\\UsrClass.dat")):
            hrel = f"{rel}\\{leaf}"
            if not view.isfile(hrel):
                continue
            h = hs.open(hrel, f"{leaf}:{k.name}")
            if h is None:
                raise PlanRefused([f"{hrel} can't be read ({hs.status.get(f'{leaf}:{k.name}', {}).get('error', 'unreadable')})"])
            uout, urep = UserHiveBuild(h.root, kind, rw, timestamp=h.base.timestamp).run()
            name = f"{kind}:{k.name}"
            hives[name] = write_hive(uout, timestamp=h.base.timestamp, template=h.base)
            reports[name] = urep
            users.append({"name": name, "sid": k.name, "path": hrel,
                          "logs": [hrel + s for s in HIVE_LOGS if view.isfile(hrel + s)]})

    # -- ops -------------------------------------------------------------------------
    o = _Ops()
    for d in ("$X2X", STATE, STATE + "\\boot-backup", STATE + "\\hives-built", FIRSTBOOT_DIR, PRESERVED, SET_ASIDE):
        o.add("prepare", "mkdir", {"op": "rmdir_if_empty", "path": d}, path=d)
    o.add("prepare", "write_state", {"op": "delete_created", "path": STATE + "\\plan.json"},
          files=["plan.json", "plan.sha256", "assessment.json"])
    o.add("prepare", "backup_boot_files", {"op": "none"}, volume="system", files=["bootmgr", "Boot"],
          to=STATE + "\\boot-backup")
    for name in fp.moved_aside:
        o.rename("move_aside", name, f"{PRESERVED}\\{name}")
    for name in fp.os_files:
        o.add("move_aside", "delete_os_file", {"op": "none", "note": "re-created by Windows"}, path=name)
    creates = sorted((e.name for e in (inp.image_listing.children("") or {}).values()), key=str.lower)
    o.add("apply_image", "apply_image", {"op": "remove_applied", "paths": creates}, wim=inp.image.get("path"),
          index=inp.image.get("index"), name=inp.image.get("name"), edition=inp.image.get("edition"),
          build=inp.image.get("build"), creates=creates)
    for d in fp.set_aside:
        o.rename("set_aside", d, f"{SET_ASIDE}\\{d}")
    for c in fp.carries:
        args = {"kind": "dir" if c.is_dir else "file", "why": c.why}
        if c.how == "rename":
            o.rename("carry", c.from_path, c.dst, **args)
        else:
            o.copy("carry", c.from_path, c.dst, bytes=c.size, **args)
    for c in fp.carries:
        if c.how == "rename" and c.short:
            o.add("dos_names", "set_dos_name", {"op": "restore_dos_name", "path": c.dst}, path=c.dst, short=c.short)

    img_cfg = inp.image_listing.children(CONFIG) or {}
    for name in ("SOFTWARE", "SYSTEM", "SAM", "SECURITY"):
        dst = f"{CONFIG}\\{name}"
        for f in [name] + [name + s for s in HIVE_LOGS]:
            if f.lower() in {e.name.lower() for e in img_cfg.values()}:
                o.rename("hives", f"{CONFIG}\\{f}", f"{SET_ASIDE}\\{CONFIG}\\{f}")
        if name in hives:
            o.add("hives", "write_hive", {"op": "delete_created", "path": dst}, path=dst, hive=name,
                  sha256=_sha(hives[name]), bytes=len(hives[name]))
        else:                                          # SAM, SECURITY: byte-identical, with their logs (DESIGN §6.6)
            for f in [name] + [name + s for s in HIVE_LOGS]:
                if view.isfile(f"{CONFIG}\\{f}"):
                    o.copy("hives", f"{PRESERVED}\\{CONFIG}\\{f}", f"{CONFIG}\\{f}", kind="file", why="transplanted as-is")
    for u in users:
        for f in [u["path"]] + u["logs"]:
            o.rename("hives", f, f + X86_SUFFIX, why="the user's original hive, kept")
        o.add("hives", "write_hive", {"op": "delete_created", "path": u["path"]}, path=u["path"], hive=u["name"],
              sha256=_sha(hives[u["name"]]), bytes=len(hives[u["name"]]))
    o.add("boot", "replace_boot_files", {"op": "restore_boot_files", "files": ["bootmgr"], "suffix": X86_SUFFIX,
                                         "from": STATE + "\\boot-backup"},
          volume="system", source="Windows\\Boot\\PCAT", files=["bootmgr"], suffix=X86_SUFFIX, untested=True)
    o.add("boot", "check_bcd", {"op": "none"}, volume="system", untested=True)
    o.add("firstboot", "write_firstboot_payload", {"op": "delete_created", "path": FIRSTBOOT_DIR}, path=FIRSTBOOT_DIR)
    if inp.image_listing.has("Windows\\Setup\\State\\State.ini"):
        o.rename("firstboot", "Windows\\Setup\\State\\State.ini", f"{SET_ASIDE}\\Windows\\Setup\\State\\State.ini")
    o.add("firstboot", "write_file", {"op": "delete_created", "path": "Windows\\Setup\\State\\State.ini"},
          path="Windows\\Setup\\State\\State.ini", text=STATE_INI, why="D-011: no OOBE")
    o.add("seal", "seal_journal", {"op": "none"})

    src_os = a.get("source", {}).get("os", {})
    ident = a.get("source", {}).get("identity", {})
    doc = {
        "schema": "x2x.plan", "version": 1, "x2x_version": __version__,
        "source": {"computer_name": ident.get("computer_name"), "edition": src_os.get("edition_id"),
                   "build": src_os.get("build"), "ubr": src_os.get("ubr"), "drive": drive},
        "target_image": {k: inp.image.get(k) for k in ("path", "index", "name", "edition", "build", "arch")},
        "assessment_verdict": a.get("verdict"),
        "baseline": "x86 baseline" if inp.baseline_listing is not None else "none (image as baseline)",
        "files": fp.as_dict(),
        "hives": {n: {"sha256": _sha(b), "bytes": len(b), "report": reports[n]} for n, b in sorted(hives.items())},
        "first_boot": {"launcher": launcher, "actions": reports["SYSTEM"].get("first_boot", [])},
        "ops": o.ops,
        "warnings": sorted(set(warnings + reports["SYSTEM"].get("warnings", []))),
        "summary": {"ops": len(o.ops), "by_phase": {ph: sum(1 for x in o.ops if x["phase"] == ph) for ph in PHASES},
                    **fp.as_dict()["totals"], "hives_built": len(hives)},
    }
    return Plan(doc, hives)


def render_dry_run(plan: Plan) -> str:
    """Human-readable listing of every op, phase by phase."""
    d = plan.doc
    lines = [f"x2x plan (dry run): {d['source'].get('computer_name') or '?'} "
             f"{d['source'].get('edition') or ''} {d['source'].get('build') or ''} -> "
             f"{d['target_image'].get('name') or d['target_image'].get('path')}",
             f"baseline: {d['baseline']}; {d['summary']['ops']} operations; "
             f"{d['summary']['renames']} renames, {d['summary']['copies']} copies "
             f"({d['summary']['bytes_copied'] / 2**20:.1f} MiB), {d['summary']['hives_built']} hives built",
             f"plan sha256: {plan.sha256()}", ""]
    phase = None
    for op in d["ops"]:
        if op["phase"] != phase:
            phase = op["phase"]
            lines.append(f"== {phase}")
        args = {k: v for k, v in op.items() if k not in ("id", "phase", "op", "undo", "why", "text")}
        if op["op"] in ("rename", "copy"):
            desc = f"{op['from']}  ->  {op['to']}"
        else:
            desc = " ".join(f"{k}={v}" for k, v in args.items())
        lines.append(f"  {op['id']} {op['op']:<22} {desc}" + ("   [UNTESTED]" if op.get("untested") else ""))
    left = d["files"]["left_in_preserved"]
    if left:
        lines += ["", "left in $X2X\\preserved (deleted only by finalize):"]
        for reason, g in left.items():
            lines.append(f"  {g['count']:>5}  {reason}")
    for w in d["warnings"]:
        lines.append(f"WARNING: {w}")
    return "\n".join(lines) + "\n"
