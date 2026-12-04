#!/usr/bin/env python3
"""Oracle diff (TR-002): does x2x's registry build reproduce a native x64 install?

Inputs are four collector fixtures (directories, .zip, or the first part of a
split .zip.001):

  golden-clean   x86 Windows 10, clean           (the baseline)
  golden-corpus  the same VM after Install-X2XCorpus.ps1  (the conversion source)
  oracle-clean   x64 Windows 10, same build, clean        (stands in for the x64 image)
  oracle-corpus  the same x64 VM after Install-X2XCorpus.ps1  (ground truth)

For each hive, the ground truth is diff(oracle-clean, oracle-corpus): what the
32-bit installer really did on x64. x2x's prediction is diff(oracle-clean,
x2x build of golden-corpus on top of oracle-clean) for SOFTWARE and SYSTEM, and
diff(golden-clean, rewritten golden-corpus) for the user hives. The two are
compared change by change. Changes that mention the corpus (markers) must match;
everything else is Windows churn between snapshots and is only counted.

Relocations: the corpus's folders by default, more with --reloc. (When the M3
planner exists, its relocation table replaces this.) Short names come from the
fixtures' manifests.

  python3 tools/oracle/oracle_diff.py --golden-clean F1 --golden-corpus F2 \\
      --oracle-clean F3 --oracle-corpus F4 --out /tmp/oracle

Writes <out>/oracle-diff.json and oracle-diff.txt (plus each build's own report).
Exit code: the number of corpus differences (0 = x2x matches the oracle), capped at 125.
"""
from __future__ import annotations

import argparse
import gzip
import io
import json
import os
import sys
import zipfile
from pathlib import Path
from typing import Iterable, Optional

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from x2x.core.paths import WinEnv  # noqa: E402
from x2x.core.rewrite import ChainNames, DictNames, PathRewriter, relocated_names  # noqa: E402
from x2x.hive.diff import Change, diff_trees, show  # noqa: E402
from x2x.hive.regf import Hive, name_key  # noqa: E402
from x2x.plan.software import SoftwareBuild  # noqa: E402
from x2x.plan.system import SystemBuild  # noqa: E402
from x2x.plan.userhive import UserHiveBuild  # noqa: E402

DEFAULT_RELOCS = {
    "C:\\Program Files\\x2x Corpus": "C:\\Program Files (x86)\\x2x Corpus",
    "C:\\Program Files\\Common Files\\x2x Corpus": "C:\\Program Files (x86)\\Common Files\\x2x Corpus",
    "C:\\Windows\\System32\\x2xcorpus32.exe": "C:\\Windows\\SysWOW64\\x2xcorpus32.exe",
}
DEFAULT_MARKERS = ("x2x corpus", "x2xcorpus", "x2xcor~", "{a1c0e000-0000-4000-8000-00000000c001}", ".x2xc")
HIVES = ("software", "system", "ntuser", "usrclass")


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

class Fixture:
    """A collector fixture: an extracted directory, a .zip, or split .zip.001/.002/..."""

    def __init__(self, path: str):
        self.path = Path(path)
        self._zip: Optional[zipfile.ZipFile] = None
        self._members: dict[str, str] = {}
        if self.path.is_dir():
            return
        if self.path.name.endswith(".001"):
            stem = self.path.name[:-4]
            parts = sorted(self.path.parent.glob(stem + ".[0-9][0-9][0-9]"))
            data = b"".join(p.read_bytes() for p in parts)
            self._zip = zipfile.ZipFile(io.BytesIO(data))
        else:
            self._zip = zipfile.ZipFile(self.path)
        self._members = {n.replace("\\", "/").lower(): n for n in self._zip.namelist()}

    def names(self) -> list[str]:
        if self._zip is None:
            return [p.relative_to(self.path).as_posix() for p in self.path.rglob("*") if p.is_file()]
        return [n.replace("\\", "/") for n in self._zip.namelist()]

    def read(self, rel: str) -> Optional[bytes]:
        if self._zip is None:
            p = self.path / rel
            return p.read_bytes() if p.is_file() else None
        n = self._members.get(rel.lower())
        return self._zip.read(n) if n is not None else None

    def hive(self, rel: str) -> Optional[Hive]:
        data = self.read(rel)
        return Hive(data, path=f"{self.path}:{rel}") if data is not None else None

    def user_hive(self, classes: bool) -> Optional[Hive]:
        """The first local user's hive (x2xadmin, the lowest RID >= 1000) from 'reg save' output."""
        best = None
        for n in self.names():
            low = n.lower()
            if not low.startswith("hives/saved/hku_s-1-5-21-"):
                continue
            sid = n.split("/")[-1][4:]
            is_classes = sid.lower().endswith("_classes")
            if is_classes != classes:
                continue
            rid = int(sid.removesuffix("_Classes").removesuffix("_classes").rsplit("-", 1)[1])
            if rid >= 1000 and (best is None or rid < best[0]):
                best = (rid, n)
        return self.hive(best[1]) if best else None

    def names_oracle(self, drive: str = "C:") -> Optional[DictNames]:
        raw = self.read("manifest.jsonl.gz")
        if raw is None:
            return None
        tree: dict[str, dict[str, Optional[str]]] = {}
        for line in gzip.decompress(raw).decode("utf-8").splitlines():
            if not line.strip():
                continue
            r = json.loads(line)
            p = r.get("p", "")
            if "t" not in r or p in ("", "\\"):
                continue
            p = p.strip("\\")
            parent, _, leaf = p.rpartition("\\")
            tree.setdefault(drive + ("\\" + parent if parent else ""), {})[leaf] = r.get("sn")
        return DictNames(tree)


# ---------------------------------------------------------------------------
# Comparison
# ---------------------------------------------------------------------------

def _index(changes: Iterable[Change]) -> dict[tuple, Change]:
    out = {}
    for c in changes:
        k = (name_key(c.path), 0, "") if c.value is None else (name_key(c.path), 1, name_key(c.value))
        out[k] = c
    return out


def _marked(c: Change, markers: tuple[str, ...]) -> bool:
    text = " ".join([c.path, c.value or "", show(c.after) if c.after else "", show(c.before) if c.before else ""]).lower()
    return any(m in text for m in markers)


def _prefix(path: str, depth: int = 3) -> str:
    return "\\".join(path.split("\\")[:depth])


def compare(truth: Iterable[Change], ours: Iterable[Change], markers: tuple[str, ...]) -> dict:
    t, o = _index(truth), _index(ours)
    corpus = {"matched": 0, "missing": [], "extra": [], "mismatched": []}
    other = {"matched": 0, "missing": 0, "extra": 0, "mismatched": 0}
    top: dict[str, dict[str, int]] = {"missing": {}, "extra": {}, "mismatched": {}}
    for k in sorted(set(t) | set(o)):
        tc, oc = t.get(k), o.get(k)
        c = tc or oc
        if tc is not None and oc is not None:
            same = tc.op == oc.op and ((tc.after is None and oc.after is None) or
                                        (tc.after is not None and oc.after is not None and
                                         (tc.after.type, tc.after.data) == (oc.after.type, oc.after.data)))
            kind = "matched" if same else "mismatched"
        else:
            kind = "missing" if oc is None else "extra"
        if _marked(c, markers) or (oc is not None and _marked(oc, markers)):
            if kind == "matched":
                corpus["matched"] += 1
            elif kind == "mismatched":
                corpus["mismatched"].append({"truth": tc.as_dict(), "x2x": oc.as_dict()})
            else:
                corpus[kind].append(c.as_dict())
        else:
            if kind == "matched":
                other["matched"] += 1
            else:
                other[kind] += 1
                p = _prefix(c.path)
                top[kind][p] = top[kind].get(p, 0) + 1
    other["top"] = {k: sorted(v.items(), key=lambda kv: (-kv[1], kv[0]))[:25] for k, v in top.items()}
    return {"corpus": corpus, "other": other}


# ---------------------------------------------------------------------------
# Run
# ---------------------------------------------------------------------------

def build_rewriter(gcorpus: Fixture, ocorpus: Fixture, relocs: dict[str, str]) -> PathRewriter:
    src = gcorpus.names_oracle()
    dst = ocorpus.names_oracle()
    return PathRewriter(relocs, WinEnv.defaults_x86(), src_names=src,
                        dst_names=ChainNames(relocated_names(relocs, src), dst))


def run(gclean: Fixture, gcorpus: Fixture, oclean: Fixture, ocorpus: Fixture, *, relocs: dict[str, str],
        markers: tuple[str, ...], hives: tuple[str, ...] = HIVES, log=print) -> tuple[dict, dict]:
    rw = build_rewriter(gcorpus, ocorpus, relocs)
    results: dict = {}
    builds: dict = {}

    def need(f: Fixture, rel: str) -> Hive:
        h = f.hive(rel)
        if h is None:
            raise SystemExit(f"{f.path}: {rel} missing")
        return h

    for name in hives:
        log(f"[{name}] building and diffing ...")
        if name in ("software", "system"):
            rel = f"hives/saved/{name.upper()}"
            gc, gk, oc, ok = need(gclean, rel), need(gcorpus, rel), need(oclean, rel), need(ocorpus, rel)
            if name == "software":
                out, rep = SoftwareBuild(gk.root, oc.root, baseline_root=gc.root, rewriter=rw).run()
            else:
                out, rep = SystemBuild(gk.root, oc.root, baseline_root=gc.root, rewriter=rw, boot_key=False).run()
            truth = diff_trees(oc.root, ok.root)
            ours = diff_trees(oc.root, out)
        else:
            classes = name == "usrclass"
            gc, gk = gclean.user_hive(classes), gcorpus.user_hive(classes)
            oc, ok = oclean.user_hive(classes), ocorpus.user_hive(classes)
            if None in (gc, gk, oc, ok):
                results[name] = {"skipped": "user hive missing in a fixture"}
                continue
            out, rep = UserHiveBuild(gk.root, name, rw).run()
            truth = diff_trees(oc.root, ok.root)
            ours = diff_trees(gc.root, out)
        results[name] = compare(truth, ours, markers)
        builds[name] = rep
    return results, builds


def summary(results: dict) -> tuple[str, int]:
    lines, bad = [], 0
    for name, r in results.items():
        if "skipped" in r:
            lines.append(f"{name.upper():9} skipped: {r['skipped']}")
            continue
        c, o = r["corpus"], r["other"]
        n = len(c["missing"]) + len(c["extra"]) + len(c["mismatched"])
        bad += n
        lines.append(f"{name.upper():9} corpus: {c['matched']} matched, {len(c['missing'])} missing, "
                     f"{len(c['extra'])} extra, {len(c['mismatched'])} mismatched   "
                     f"(other changes: {o['matched']} matched, {o['missing']} missing, {o['extra']} extra, "
                     f"{o['mismatched']} mismatched)")
        for kind in ("missing", "extra"):
            for ch in c[kind]:
                lines.append(f"  {kind:10} {ch['op']:14} {ch['key']}" + (f" : {ch['value']!r}" if "value" in ch else "")
                             + (f" = {ch.get('after') or ch.get('before')}" if ("after" in ch or "before" in ch) else ""))
        for m in c["mismatched"]:
            t, x = m["truth"], m["x2x"]
            lines.append(f"  mismatched {t['key']}" + (f" : {t['value']!r}" if "value" in t else ""))
            lines.append(f"     oracle: {t['op']} {t.get('after', '')}")
            lines.append(f"     x2x:    {x['op']} {x.get('after', '')}")
    lines.append(f"corpus differences: {bad}")
    return "\n".join(lines) + "\n", bad


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    for a in ("golden-clean", "golden-corpus", "oracle-clean", "oracle-corpus"):
        ap.add_argument(f"--{a}", required=True, help="fixture directory, .zip or .zip.001")
    ap.add_argument("--out", required=True, help="output directory")
    ap.add_argument("--reloc", action="append", default=[], metavar="SRC=DST", help="extra relocation (repeatable)")
    ap.add_argument("--marker", action="append", default=[], help="extra corpus marker (case-insensitive substring)")
    ap.add_argument("--hives", default=",".join(HIVES), help=f"comma list of {','.join(HIVES)}")
    a = ap.parse_args(argv)
    relocs = dict(DEFAULT_RELOCS)
    for r in a.reloc:
        s, _, d = r.partition("=")
        if not d:
            ap.error(f"--reloc {r!r}: expected SRC=DST")
        relocs[s] = d
    hives = tuple(h.strip().lower() for h in a.hives.split(",") if h.strip())
    for h in hives:
        if h not in HIVES:
            ap.error(f"--hives: unknown {h!r}")
    markers = tuple(m.lower() for m in DEFAULT_MARKERS + tuple(a.marker))
    results, builds = run(Fixture(a.golden_clean), Fixture(a.golden_corpus), Fixture(a.oracle_clean),
                          Fixture(a.oracle_corpus), relocs=relocs, markers=markers, hives=hives,
                          log=lambda s: print(s, file=sys.stderr))
    os.makedirs(a.out, exist_ok=True)
    doc = {"schema": "x2x.oracle-diff", "version": 1, "relocations": dict(sorted(relocs.items())),
           "markers": list(markers), "hives": results}
    Path(a.out, "oracle-diff.json").write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    for name, rep in builds.items():
        Path(a.out, f"build-{name}.json").write_text(json.dumps(rep, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    text, bad = summary(results)
    Path(a.out, "oracle-diff.txt").write_text(text, encoding="utf-8")
    sys.stdout.write(text)
    return min(bad, 125)


if __name__ == "__main__":
    sys.exit(main())
