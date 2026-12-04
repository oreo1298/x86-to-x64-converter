"""The conversion journal (DESIGN §3): one JSON object per line, fsynced after every line.

Events, in the order the executor writes them:

  start        once per run: plan sha256, x2x version, mode (convert | resume | rollback)
  begin        before an op touches the disk; carries facts needed to undo it (e.g. the
               short name of a renamed entry, the size of a copied file)
  done         after the op's effect is verified
  fail         the op raised; the run stops
  undo_begin / undo_done / undo_fail     the same for rollback
  sealed       the last forward op finished (also written as `journal.sealed`)

A crash can leave a torn last line: it is ignored. A torn line anywhere else
means the file was damaged, and reading refuses.
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from typing import Optional

EVENTS = ("start", "begin", "done", "fail", "undo_begin", "undo_done", "undo_fail", "sealed")


class JournalError(Exception):
    pass


def read(path: str) -> list[dict]:
    if not os.path.exists(path):
        return []
    with open(path, "rb") as f:
        lines = f.read().split(b"\n")
    out: list[dict] = []
    for i, raw in enumerate(lines):
        if not raw.strip():
            continue
        try:
            e = json.loads(raw)
        except ValueError:
            if all(not x.strip() for x in lines[i + 1:]):
                break                                  # torn final line: the write never completed
            raise JournalError(f"{path}: line {i + 1} is damaged and isn't the last line")
        if not isinstance(e, dict) or e.get("event") not in EVENTS:
            raise JournalError(f"{path}: line {i + 1}: not a journal event")
        out.append(e)
    return out


@dataclass
class State:
    """What a journal says happened, per op id."""
    plan_sha256: Optional[str] = None
    begun: dict[str, dict] = field(default_factory=dict)       # id -> its begin event
    done: set[str] = field(default_factory=set)
    failed: dict[str, str] = field(default_factory=dict)
    undone: set[str] = field(default_factory=set)
    undo_begun: set[str] = field(default_factory=set)
    sealed: bool = False
    sealed_by: Optional[str] = None

    @property
    def in_flight(self) -> list[str]:
        """Ops begun but neither done nor failed (the run stopped inside them)."""
        return sorted(i for i in self.begun if i not in self.done and i not in self.failed)

    @property
    def applied(self) -> list[str]:
        """Ops whose effect may be on disk and isn't undone yet, oldest first."""
        return sorted(i for i in self.begun if i not in self.undone)


def state(events: list[dict]) -> State:
    st = State()
    for e in events:
        ev, i = e["event"], e.get("id")
        if ev == "start":
            if st.plan_sha256 not in (None, e.get("plan_sha256")):
                raise JournalError("journal mixes two plans")
            st.plan_sha256 = e.get("plan_sha256")
        elif ev == "begin":                            # a (re)run of the op: earlier outcomes are history
            st.begun[i] = e
            st.failed.pop(i, None)
            st.done.discard(i)
            st.undone.discard(i)
            st.undo_begun.discard(i)
        elif ev == "done":
            st.done.add(i)
        elif ev == "fail":
            st.failed[i] = e.get("error", "")
        elif ev == "undo_begin":
            st.undo_begun.add(i)
        elif ev == "undo_done":
            st.undone.add(i)
            if i is not None and i == st.sealed_by:
                st.sealed = False
        elif ev == "sealed":
            st.sealed = True
            st.sealed_by = i
    return st


class Journal:
    def __init__(self, path: str, *, sync: bool = True):
        self.path = path
        self.sync = sync
        self.seq = len(read(path))
        self._f = open(path, "ab")

    def record(self, event: str, op_id: Optional[str] = None, **extra) -> dict:
        assert event in EVENTS, event
        self.seq += 1
        e = {"seq": self.seq, "event": event, **({"id": op_id} if op_id is not None else {}), **extra}
        self._f.write(json.dumps(e, sort_keys=True, ensure_ascii=False).encode("utf-8") + b"\n")
        self._f.flush()
        if self.sync:
            os.fsync(self._f.fileno())
        return e

    def close(self) -> None:
        self._f.close()

    def __enter__(self) -> "Journal":
        return self

    def __exit__(self, *exc) -> None:
        self.close()
