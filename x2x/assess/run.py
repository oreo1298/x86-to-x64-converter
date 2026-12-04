"""`x2x assess`: collect facts, run checks, build the inventory, assemble the
assessment document (schema x2x.assessment v1, see x2x/schema/assessment-v1.schema.json).

The document is deterministic for a given input (sorted lists, no clock) unless the
caller passes `generated_at`.
"""
from __future__ import annotations

from collections import Counter
from typing import Optional

from x2x import __version__
from x2x.assess import checks as checkmod
from x2x.assess import collect
from x2x.assess.cpu import CpuFacts
from x2x.assess.inventory import Inventory
from x2x.core.srcview import SourceView
from x2x.core.wiminfo import WimImage, read_wim

SCHEMA = "x2x.assessment"
SCHEMA_VERSION = "1.0"


def assess(view: SourceView, *, device_path: Optional[str] = None, system_partition: Optional[SourceView] = None,
           image_path: Optional[str] = None, image_index: Optional[int] = None, runtime_cpu: Optional[CpuFacts] = None,
           same_machine: Optional[bool] = None, hive_overrides: Optional[dict[str, str]] = None, mode: str = "offline",
           scan_16bit: bool = True, drivers_supplied: Optional[list[str]] = None, generated_at: Optional[str] = None,
           extra_facts: Optional[dict] = None, extra_checks: Optional[list[dict]] = None,
           extra_notes: Optional[list[str]] = None) -> dict:
    facts = collect.collect_offline(view, device_path=device_path, runtime_cpu=runtime_cpu, system_partition=system_partition,
                                    same_machine=same_machine, hive_overrides=hive_overrides, mode=mode)
    if extra_facts:
        for k, v in extra_facts.items():
            if isinstance(v, dict) and isinstance(facts.get(k), dict):
                facts[k].update(v)
            else:
                facts[k] = v
    target: Optional[WimImage] = None
    target_doc = None
    notes: list[str] = []
    if image_path:
        try:
            wi = read_wim(image_path)
            if image_index is None and len(wi.images) > 1:     # multi-edition ISO: match the source's edition
                hits = wi.for_edition((facts.get("os") or {}).get("EditionID") or "")
                if len(hits) == 1:
                    image_index = hits[0]
                    notes.append(f"target image index {image_index}: the amd64 image of the source's edition")
                else:
                    notes.append(f"{len(wi.images)} images in {image_path}, {len(hits)} amd64 of the source's edition: "
                                 "checked index 1; give --index")
            target = wi.image(image_index or 1)
            if target is None:
                notes.append(f"image index {image_index} not found in {image_path}")
            else:
                target_doc = {"path": image_path, "index": target.index, "name": target.name, "edition": target.edition,
                              "arch": target.arch, "build": target.build, "spbuild": target.spbuild,
                              "total_bytes": target.total_bytes}
        except (OSError, ValueError) as e:
            notes.append(f"couldn't read the target image: {e}")
    chk = checkmod.run_checks(facts, live=(mode == "live"), target=target, drivers_supplied=drivers_supplied)
    if extra_checks:                       # authoritative live answers replace offline ones with the same id
        ids = {c["id"] for c in extra_checks}
        chk = [c for c in chk if c["id"] not in ids] + list(extra_checks)
    notes += extra_notes or []
    items: list[dict] = []
    if facts.get("windows_found") and facts.get("control_set"):
        inv = Inventory(facts, scan_16bit=scan_16bit)
        items = inv.run()
        notes += inv.notes
        users = [{"sid": u["sid"], "profile": u["profile"]} for u in inv.users]
    else:
        users = []
    doc = {
        "schema": SCHEMA,
        "schema_version": SCHEMA_VERSION,
        "tool": {"name": "x2x", "version": __version__},
        "generated_at": generated_at,
        "mode": mode,
        "verdict": checkmod.verdict(chk),
        "source": _source(facts, users),
        "target": target_doc,
        "checks": chk,
        "items": items,
        "summary": _summary(chk, items),
        "notes": sorted(set(notes)),
    }
    return _clean(doc)


def _source(facts: dict, users: list[dict]) -> dict:
    os_f = dict(facts.get("os") or {})
    pk = os_f.pop("product_key", None)
    src = {
        "windows_found": bool(facts.get("windows_found")),
        "os": {
            "product_name": os_f.get("ProductName"), "edition_id": os_f.get("EditionID"),
            "composition_edition_id": os_f.get("CompositionEditionID"), "build": os_f.get("build"), "ubr": os_f.get("UBR"),
            "display_version": os_f.get("DisplayVersion") or os_f.get("ReleaseId"), "arch": os_f.get("arch"),
            "installation_type": os_f.get("InstallationType"), "build_lab": os_f.get("BuildLabEx"),
            "insider": os_f.get("insider"),
            "product_key": ({k: v for k, v in pk.items() if not k.startswith("_")} if pk else None),
        } if facts.get("os") else None,
        "identity": facts.get("identity"),
        "cpu": facts.get("cpu"),
        "firmware_type": {1: "bios", 2: "uefi"}.get(facts.get("firmware_type")),
        "disk": facts.get("disk"),
        "volume": facts.get("volume"),
        "boot": facts.get("boot"),
        "storage_controllers": facts.get("storage_controllers"),
        "pending": facts.get("pending"),
        "power": facts.get("power"),
        "users": users,
        "hives": facts.get("hives"),
        "control_set": facts.get("control_set"),
    }
    return src


def _summary(chk: list[dict], items: list[dict]) -> dict:
    c = Counter(x["status"] for x in chk)
    i = Counter(x["outcome"] for x in items)
    k = Counter(x["kind"] for x in items)
    return {"checks": dict(sorted(c.items())), "items_by_outcome": dict(sorted(i.items())),
            "items_by_kind": dict(sorted(k.items())), "wont_work": i.get("wont_work", 0),
            "blockers": sorted(x["reason_code"] for x in chk if x["status"] == "fail" and x.get("reason_code"))}


def _clean(o):
    """Drop private ('_'-prefixed) keys; make everything JSON-ready and stable."""
    if isinstance(o, dict):
        return {k: _clean(v) for k, v in o.items() if not (isinstance(k, str) and k.startswith("_"))}
    if isinstance(o, (list, tuple)):
        return [_clean(v) for v in o]
    if isinstance(o, bytes):
        return o.hex()
    if isinstance(o, (str, int, float, bool)) or o is None:
        return o
    return str(o)
