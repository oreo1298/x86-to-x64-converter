"""The offline stage: run a plan's ops against a volume, journaled, resumable, reversible.

  Executor(plan_doc, plan_sha256, vol, sysvol, ...).run()       convert (or resume)
  Executor(...).rollback()                                       undo everything applied

Rules (DESIGN §4, CLAUDE.md safety rules):
- Every op checks its precondition before it touches anything (a rename's target must
  not exist, a copy's source must, ...), journals `begin`, acts, verifies the effect
  (digests for copies and written files) and journals `done`.
- Hive bytes must hash to what the plan recorded (D-013), checked for all hives before
  the first op runs.
- An op that was in flight when a run stopped is undone, then redone; its undo is
  written to be safe in any partial state.
- Rollback replays the undo records of every applied op in reverse, and stops at the
  first one that fails (later undos depend on earlier ones).
- Removal happens only for things an op created (`delete_created`, `remove_applied`)
  and pagefile/hiberfil/swapfile; volumes refuse the root and `$X2X\\preserved`.

The same code runs the dry run, on VirtualVolume over the source and image listings,
so a plan is replayed end to end before anything touches a disk.
"""
from __future__ import annotations

import hashlib
import time
from typing import Callable, Optional

from x2x.hive.regf import Hive, name_key
from x2x.stage import journal as jmod
from x2x.stage.volume import VirtualVolume, Volume, norm, split

STATE = "$X2X\\state"
JOURNAL = STATE + "\\journal.jsonl"
SEALED = STATE + "\\journal.sealed"
OS_FILES = {"pagefile.sys", "swapfile.sys", "hiberfil.sys"}
WINLOAD = "\\windows\\system32\\winload.exe"


class StageError(Exception):
    pass


class MemoryJournal:
    """Journal with the same interface, kept in memory (dry run)."""

    def __init__(self, events: Optional[list[dict]] = None):
        self.events = list(events or [])
        self.seq = len(self.events)

    def record(self, event: str, op_id: Optional[str] = None, **extra) -> dict:
        self.seq += 1
        e = {"seq": self.seq, "event": event, **({"id": op_id} if op_id is not None else {}), **extra}
        self.events.append(e)
        return e

    def close(self) -> None:
        pass


Applier = Callable[[Volume, dict], list[str]]


def wimlib_applier(*, extra: tuple[str, ...] = ()) -> Applier:
    """Apply with wimlib-imagex into a LocalVolume's root; returns the new top-level names."""
    from x2x.core import wimtool
    from x2x.stage.volume import LocalVolume

    def apply(vol: Volume, op: dict) -> list[str]:
        assert isinstance(vol, LocalVolume)
        before = {name_key(n) for n in vol.listdir("")}
        wimtool.apply(op["wim"], int(op["index"]), vol.root, extra=extra)
        return [n for n in vol.listdir("") if name_key(n) not in before]
    return apply


def virtual_applier(image_listing) -> Applier:
    def apply(vol: Volume, op: dict) -> list[str]:
        assert isinstance(vol, VirtualVolume)
        return vol.attach(image_listing)
    return apply


class Executor:
    def __init__(self, plan: dict, plan_sha256: str, vol: Volume, sysvol: Optional[Volume] = None, *,
                 hives: Optional[dict[str, bytes]] = None, state_files: Optional[dict[str, bytes]] = None,
                 payload: Optional[dict[str, bytes]] = None, applier: Optional[Applier] = None,
                 journal=None, strict_short_names: bool = True, log: Callable[[str], None] = lambda s: None):
        if plan.get("schema") != "x2x.plan" or plan.get("version") != 1:
            raise StageError("not an x2x plan (schema x2x.plan v1)")
        self.plan = plan
        self.sha = plan_sha256
        self.vol = vol
        self.sysvol = sysvol if sysvol is not None else vol
        self.hives = hives or {}
        self.state_files = state_files or {}
        self.payload = payload or {}
        self.applier = applier
        self.strict_short = strict_short_names
        self.log = log
        self.ops = plan["ops"]
        self.by_id = {o["id"]: o for o in self.ops}
        self._journal = journal
        self._events: list[dict] = []

    # -- journal ----------------------------------------------------------------------
    def _open_journal(self):
        if self._journal is not None:
            return self._journal
        if not self.vol.is_dir(STATE):
            return None
        from x2x.stage.volume import LocalVolume
        if not isinstance(self.vol, LocalVolume):
            self._journal = MemoryJournal()
        else:
            self._journal = jmod.Journal(self.vol.path(JOURNAL))
        return self._journal

    def _rec(self, event: str, op_id: Optional[str] = None, **extra) -> None:
        j = self._open_journal()
        if j is None:                                   # before $X2X\state exists: held, then written
            self._events.append({"event": event, "id": op_id, **extra})
            return
        if self._events:
            held, self._events = self._events, []
            for e in held:
                j.record(e.pop("event"), e.pop("id"), **e)
        j.record(event, op_id, **extra)

    def _state(self) -> jmod.State:
        j = self._journal
        if isinstance(j, MemoryJournal):
            return jmod.state(j.events)
        from x2x.stage.volume import LocalVolume
        if isinstance(self.vol, LocalVolume) and self.vol.exists(JOURNAL):
            return jmod.state(jmod.read(self.vol.path(JOURNAL)))
        return jmod.State()

    # -- convert ----------------------------------------------------------------------
    def preflight(self) -> None:
        for op in self.ops:
            if op["op"] == "write_hive":
                data = self.hives.get(op["hive"])
                if data is None:
                    raise StageError(f"op {op['id']}: hive {op['hive']} wasn't supplied")
                got = hashlib.sha256(data).hexdigest()
                if got != op["sha256"]:
                    raise StageError(f"op {op['id']}: hive {op['hive']} hashes to {got[:16]}…, the plan says "
                                     f"{op['sha256'][:16]}…: the machine or the image changed since planning (D-013)")
            elif op["op"] == "apply_image" and self.applier is None:
                raise StageError("no image applier")
            elif op["op"] == "write_state":
                missing = [f for f in op.get("files", []) if f not in self.state_files]
                if missing:
                    raise StageError(f"op {op['id']}: state files not supplied: {missing}")

    def run(self, *, stop_after: Optional[str] = None) -> dict:
        """Run (or resume) the plan. `stop_after`: an op id to stop after (tests, staged runs)."""
        st = self._state()
        if st.plan_sha256 not in (None, self.sha):
            raise StageError("this volume's journal belongs to a different plan; roll that one back first")
        if st.sealed:
            return {"status": "already_converted", "ops": len(self.ops)}
        self.preflight()
        self._rec("start", mode="resume" if st.begun else "convert", plan_sha256=self.sha)
        t0 = time.time()
        ran = skipped = 0
        for op in self.ops:
            i = op["id"]
            if i in st.done and i not in st.undone:
                skipped += 1
                continue
            if i in st.begun and i not in st.undone:     # in flight (or failed) last time: undo, then redo
                self.log(f"{i} {op['op']}: was interrupted, undoing before redoing")
                self._undo_one(op, st.begun[i])
            ran += 1
            self._do(op)
            if stop_after == i:
                return {"status": "stopped", "after": i, "ran": ran, "skipped": skipped}
        return {"status": "sealed", "ran": ran, "skipped": skipped, "seconds": round(time.time() - t0, 1)}

    def _do(self, op: dict) -> None:
        i, kind = op["id"], op["op"]
        handler = getattr(self, f"_op_{kind}", None)
        if handler is None:
            raise StageError(f"op {i}: unknown op kind {kind!r}")
        pre = getattr(self, f"_pre_{kind}", None)
        facts = pre(op) if pre else {}
        self._rec("begin", i, op=kind, **(facts or {}))
        try:
            result = handler(op) or {}
        except Exception as e:
            self._rec("fail", i, error=f"{type(e).__name__}: {e}")
            raise StageError(f"op {i} {kind} failed: {e}") from e
        if kind == "seal_journal":
            return
        self._rec("done", i, **result)
        self.log(f"{i} {kind} ok")

    # -- preconditions (return facts for the begin record) ----------------------------------
    def _must_not_exist(self, vol: Volume, rel: str, i: str) -> None:
        if vol.exists(rel):
            raise StageError(f"op {i}: {rel} already exists on {vol.name}; nothing is ever overwritten")

    def _pre_mkdir(self, op):
        p = op["path"]
        if self.vol.is_dir(p) and not self.vol.listdir(p) and not self._state().begun:
            return {"existed_empty": True}             # a first run stopped before its journal existed
        self._must_not_exist(self.vol, p, op["id"])

    def _pre_rename(self, op):
        if not self.vol.exists(op["from"]):
            raise StageError(f"op {op['id']}: rename source {op['from']} doesn't exist")
        self._must_not_exist(self.vol, op["to"], op["id"])
        short = self.vol.get_short_name(op["from"])
        return {"short": short} if short else {}

    def _pre_copy(self, op):
        if not self.vol.exists(op["from"]):
            raise StageError(f"op {op['id']}: copy source {op['from']} doesn't exist")
        self._must_not_exist(self.vol, op["to"], op["id"])

    def _pre_write_hive(self, op):
        self._must_not_exist(self.vol, op["path"], op["id"])

    def _pre_write_file(self, op):
        self._must_not_exist(self.vol, op["path"], op["id"])

    def _pre_write_state(self, op):
        for f in op["files"]:
            self._must_not_exist(self.vol, f"{STATE}\\{f}", op["id"])

    def _pre_apply_image(self, op):
        clash = [n for n in op.get("creates", []) if self.vol.exists(n)]
        if clash:
            raise StageError(f"op {op['id']}: the image's top-level entries already exist: {clash[:5]}")

    def _pre_delete_os_file(self, op):
        if name_key(norm(op["path"])) not in {name_key(n) for n in OS_FILES}:
            raise StageError(f"op {op['id']}: {op['path']} isn't pagefile/swapfile/hiberfil")

    # -- ops --------------------------------------------------------------------------
    def _op_mkdir(self, op):
        if not self.vol.is_dir(op["path"]):
            self.vol.mkdir(op["path"])

    def _op_write_state(self, op):
        out = {}
        for f in op["files"]:
            rel = f"{STATE}\\{f}"
            data = self.state_files[f]
            self.vol.write_bytes(rel, data)
            out[f] = self._verify_written(rel, data)
        return {"sha256": out}

    def _verify_written(self, rel: str, data: bytes, vol: Optional[Volume] = None) -> str:
        v = vol or self.vol
        want = hashlib.sha256(data).hexdigest()
        got = v.digest(rel)
        if got != want:
            raise StageError(f"{rel}: wrote {want[:16]}…, reads back {got[:16]}…")
        return want

    def _copy_verified(self, src: str, dst: str, *, src_vol: Volume, dst_vol: Volume) -> dict:
        made = dst_vol.makedirs(split(dst)[0])
        dst_vol.copy(src, dst, src_vol=src_vol)
        a, b = src_vol.digest(src), dst_vol.digest(dst)
        if a != b:
            raise StageError(f"copy {src} -> {dst}: digests differ ({a[:16]}… vs {b[:16]}…)")
        return {"digest": a, **({"made": made} if made else {})}

    def _op_backup_boot_files(self, op):
        copied = {}
        for f in op["files"]:
            if self.sysvol.exists(f):
                copied[f] = self._copy_verified(f, f"{op['to']}\\{f}", src_vol=self.sysvol, dst_vol=self.vol)["digest"]
        if "bootmgr" in op["files"] and "bootmgr" not in copied:
            raise StageError(f"no bootmgr on the system partition ({self.sysvol.name})")
        return {"copied": copied}

    def _op_rename(self, op):
        made = self.vol.makedirs(split(op["to"])[0])
        self.vol.rename(op["from"], op["to"])
        return {"made": made} if made else {}

    def _op_copy(self, op):
        return self._copy_verified(op["from"], op["to"], src_vol=self.vol, dst_vol=self.vol)

    def _op_delete_os_file(self, op):
        if self.vol.exists(op["path"]):
            self.vol.remove(op["path"])
            return {"deleted": True}
        return {"deleted": False}

    def _op_apply_image(self, op):
        created = self.applier(self.vol, op)
        want = {name_key(n) for n in op.get("creates", [])}
        got = {name_key(n) for n in created}
        if want and got != want:
            raise StageError(f"image apply created {sorted(got ^ want)[:5]} unlike the plan")
        return {"created": sorted(created, key=str.lower)}

    def _op_set_dos_name(self, op):
        if not self.vol.supports_short_names:
            if self.strict_short:
                raise StageError(f"{self.vol.name} can't set 8.3 names; the rewritten registry relies on them")
            return {"skipped": "volume without 8.3 support (test volume)"}
        if name_key(self.vol.get_short_name(op["path"]) or "") != name_key(op["short"]):
            self.vol.set_short_name(op["path"], op["short"])
        return {}

    def _op_write_hive(self, op):
        data = self.hives[op["hive"]]
        safe = op["hive"].replace(":", "_").replace("\\", "_")
        audit = f"{STATE}\\hives-built\\{safe}"
        if not self.vol.exists(audit):
            self.vol.write_bytes(audit, data)
        self.vol.write_bytes(op["path"], data)
        return {"sha256": self._verify_written(op["path"], data)}

    def _op_replace_boot_files(self, op):  # UNTESTED-ON-WINDOWS (TR-003)
        sfx = op.get("suffix", ".x2x-x86")
        done = {}
        for f in op["files"]:
            src = f"{op['source']}\\{f}"
            if not self.vol.exists(src):
                raise StageError(f"the image has no {src}")
            if self.sysvol.exists(f):
                if self.sysvol.exists(f + sfx):
                    raise StageError(f"{f + sfx} already exists on {self.sysvol.name}")
                self.sysvol.rename(f, f + sfx)
            done[f] = self._copy_verified(src, f, src_vol=self.vol, dst_vol=self.sysvol)["digest"]
        return {"replaced": done}

    def _op_check_bcd(self, op):  # UNTESTED-ON-WINDOWS (TR-003): the BCD hypothesis
        from x2x.assess.collect import parse_bcd
        if isinstance(self.sysvol, VirtualVolume):
            return {"skipped": "dry run"}
        bcd = next((p for p in ("Boot\\BCD", "boot\\bcd") if self.sysvol.exists(p)), None)
        if bcd is None:
            raise StageError(f"no Boot\\BCD on {self.sysvol.name}")
        info = parse_bcd(Hive(self.sysvol.read_bytes(bcd), allow_dirty=True))
        loaders = [x for x in info["os_loaders"] if not x.get("winpe")]
        ok = [x for x in loaders if (x.get("path") or "").lower() == WINLOAD]
        if not ok:
            raise StageError(f"no BCD OS loader points to {WINLOAD}: {loaders}")
        return {"os_loaders": len(loaders), "winload_ok": len(ok)}

    def _op_write_firstboot_payload(self, op):
        base = op["path"]
        for rel in sorted(self.payload, key=str.lower):
            dst = f"{base}\\{rel}"
            self.vol.makedirs(split(dst)[0])
            self.vol.write_bytes(dst, self.payload[rel])
            self._verify_written(dst, self.payload[rel])
        return {"files": len(self.payload)}

    def _op_write_file(self, op):
        data = op["text"].encode("utf-8")
        self.vol.makedirs(split(op["path"])[0])
        self.vol.write_bytes(op["path"], data)
        return {"sha256": self._verify_written(op["path"], data)}

    def _op_seal_journal(self, op):
        self._rec("done", op["id"])
        self._rec("sealed", op["id"])
        if not self.vol.exists(SEALED):
            self.vol.write_bytes(SEALED, f"{self.sha}\n".encode())

    # -- rollback -----------------------------------------------------------------------
    def rollback(self) -> dict:
        st = self._state()
        if st.plan_sha256 is None:
            raise StageError("no journal on this volume: nothing to roll back")
        if st.plan_sha256 != self.sha:
            raise StageError("the journal belongs to a different plan")
        self._open_journal()
        self._rec("start", mode="rollback", plan_sha256=self.sha)
        undone = 0
        for i in reversed(st.applied):
            op = self.by_id.get(i)
            if op is None:
                raise StageError(f"journal names op {i}, which isn't in the plan")
            if op["op"] == "seal_journal":
                if self.vol.exists(SEALED):
                    self.vol.remove(SEALED)
                self._rec("undo_done", i)
                continue
            self._rec("undo_begin", i, op=op["op"])
            try:
                self._undo_one(op, st.begun.get(i, {}))
            except Exception as e:
                self._rec("undo_fail", i, error=f"{type(e).__name__}: {e}")
                raise StageError(f"rollback stopped at op {i} {op['op']}: {e}") from e
            self._rec("undo_done", i)
            undone += 1
        return {"status": "rolled_back", "undone": undone}

    def _undo_one(self, op: dict, begin: dict) -> None:
        u = op.get("undo") or {"op": "none"}
        kind = u["op"]
        if kind == "none":
            return
        if kind == "rename":
            src, dst = u["from"], u["to"]          # move `from` (the op's target) back to `to` (its source)
            if self.vol.exists(src) and not self.vol.exists(dst):
                self.vol.makedirs(split(dst)[0])
                self.vol.rename(src, dst)
            elif self.vol.exists(src) and self.vol.exists(dst):
                raise StageError(f"both {src} and {dst} exist; won't guess which is the original")
            short = begin.get("short")
            if short and self.vol.exists(dst) and self.vol.supports_short_names \
                    and name_key(self.vol.get_short_name(dst) or "") != name_key(short):
                self.vol.set_short_name(dst, short)
            for d in reversed(self._made(op)):
                if self.vol.is_dir(d) and not self.vol.listdir(d):
                    self.vol.rmdir(d)
            return
        if kind == "delete_created":
            p = u["path"]
            if self.vol.exists(p):
                self.vol.remove(p)
            if op["op"] == "write_hive":
                safe = op["hive"].replace(":", "_").replace("\\", "_")
                if self.vol.exists(f"{STATE}\\hives-built\\{safe}"):
                    self.vol.remove(f"{STATE}\\hives-built\\{safe}")
            if op["op"] == "write_state":
                for f in op.get("files", []):
                    if self.vol.exists(f"{STATE}\\{f}"):
                        self.vol.remove(f"{STATE}\\{f}")
            for d in reversed(self._made(op)):
                if self.vol.is_dir(d) and not self.vol.listdir(d):
                    self.vol.rmdir(d)
            return
        if kind == "rmdir_if_empty":
            p = u["path"]
            if p and self.vol.is_dir(p) and not self.vol.listdir(p) and name_key(p) != name_key(STATE):
                self.vol.rmdir(p)
            return
        if kind == "remove_applied":
            for n in u.get("paths") or op.get("creates") or []:
                if self.vol.exists(n):
                    self.vol.remove(n)
            return
        if kind == "restore_dos_name":
            return                                  # the carry's rename undo puts the original short name back
        if kind == "restore_boot_files":            # UNTESTED-ON-WINDOWS
            sfx = u.get("suffix", ".x2x-x86")
            for f in u.get("files", []):
                if self.sysvol.exists(f + sfx):
                    if self.sysvol.exists(f):
                        self.sysvol.remove(f)
                    self.sysvol.rename(f + sfx, f)
                elif not self.sysvol.exists(f):
                    backup = f"{u['from']}\\{f}"
                    if not self.vol.exists(backup):
                        raise StageError(f"{f} is gone from {self.sysvol.name} and has no backup")
                    self.sysvol.copy(backup, f, src_vol=self.vol)
            return
        raise StageError(f"op {op['id']}: unknown undo {kind!r}")

    def _made(self, op: dict) -> list[str]:
        """Directories an op created (from its done record), so undo can remove them if empty."""
        j = self._journal
        events = j.events if isinstance(j, MemoryJournal) else (
            jmod.read(self.vol.path(JOURNAL)) if hasattr(self.vol, "path") and self.vol.exists(JOURNAL) else [])
        made: list[str] = []
        for e in events:
            if e.get("id") == op["id"] and e["event"] == "done":
                made = e.get("made", [])
        return made


def dry_run(plan: dict, plan_sha256: str, source_listing, image_listing, *, hives: dict[str, bytes],
            system_listing=None, state_files: Optional[dict[str, bytes]] = None) -> dict:
    """Replay the whole plan on in-memory volumes; returns the executor's result plus what changed."""
    vol = VirtualVolume(source_listing, name="source (dry run)")
    sysvol = VirtualVolume(system_listing, name="system (dry run)") if system_listing is not None else vol
    files = state_files or {f: b"" for op in plan["ops"] if op["op"] == "write_state" for f in op["files"]}
    ex = Executor(plan, plan_sha256, vol, sysvol, hives=hives, state_files=files,
                  payload={"README.txt": b"dry run"}, applier=virtual_applier(image_listing), journal=MemoryJournal())
    res = ex.run()
    res["changes"] = len(vol.log) + (len(sysvol.log) if sysvol is not vol else 0)
    return res
