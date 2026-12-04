"""The first-boot payload (DESIGN §11): what x2x copies to $X2X\\state\\firstboot for the
new x64 Windows to run as SYSTEM before anyone logs on (D-011).

Not built yet (M4). Until it is, `convert --execute` is refused: a converted disk would
boot into a launcher with nothing to launch.
"""
from __future__ import annotations

import os
from pathlib import Path

PAYLOAD_DIR = Path(__file__).resolve().parents[2] / "firstboot"
REQUIRED = ("firstboot.cmd", "X2X-FirstBoot.ps1")


def payload_ready() -> tuple[bool, str]:
    missing = [f for f in REQUIRED if not (PAYLOAD_DIR / f).is_file()]
    if missing:
        return False, (f"the first-boot payload isn't built yet (missing {', '.join(missing)} in {PAYLOAD_DIR}); "
                       "a converted disk would boot into nothing, so nothing is written (M4, STATUS.md)")
    return True, ""


def payload_files() -> dict[str, bytes]:
    out: dict[str, bytes] = {}
    for base, _dirs, files in os.walk(PAYLOAD_DIR):
        for f in files:
            p = Path(base) / f
            out[str(p.relative_to(PAYLOAD_DIR)).replace("/", "\\")] = p.read_bytes()
    return out
