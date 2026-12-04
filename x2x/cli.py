"""Command-line entry point.

Pipeline: assess -> plan -> (dry-run) -> offline stage -> first-boot -> verify
-> finalize | rollback. Dry-run is the default everywhere; writing to a disk
needs --execute plus --backup-verified.
"""
from __future__ import annotations

import argparse
import sys

from x2x import __version__


def _not_yet(name: str):
    def run(args: argparse.Namespace) -> int:
        print(f"x2x {name}: not implemented yet (see STATUS.md)", file=sys.stderr)
        return 3
    return run


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="x2x", description=__doc__.splitlines()[0])
    p.add_argument("--version", action="version", version=f"x2x {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)
    for name in ("assess", "plan", "convert", "verify", "finalize", "rollback"):
        sp = sub.add_parser(name)
        sp.set_defaults(func=_not_yet(name))
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
