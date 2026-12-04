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
    sa.add_argument("--index", type=int, help="image index in --image (default 1)")
    sa.add_argument("--driver", action="append", help="x64 driver (.inf) to supply for the boot storage controller; repeatable")
    sa.add_argument("--json", help="write the assessment JSON (schema x2x.assessment v1) here")
    sa.add_argument("--html", help="write the customer report (HTML) here")
    sa.add_argument("--no-16bit-scan", action="store_true", help="skip scanning program folders for 16-bit executables")
    sa.add_argument("--timestamp", action="store_true", help="record the generation time (off by default: reproducible output)")
    sa.add_argument("--quiet", action="store_true", help="don't print the text report")
    sa.set_defaults(func=cmd_assess)
    for name in ("plan", "convert", "verify", "finalize", "rollback"):
        sp = sub.add_parser(name)
        sp.set_defaults(func=_not_yet(name))
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
