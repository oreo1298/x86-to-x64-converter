"""Validate the live assessment the Windows CI runner produced (x64 host: must be blocked)."""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from tests.minischema import validate  # noqa: E402

doc = json.load(open(sys.argv[1], encoding="utf-8"))
schema = json.load(open(os.path.join(os.path.dirname(__file__), "..", "..", "x2x", "schema", "assessment-v1.schema.json")))
errs = validate(doc, schema)
print("schema errors:", errs)
src = doc["source"]
print(json.dumps({k: src.get(k) for k in ("os", "cpu", "firmware_type", "hives", "disk", "storage_controllers")}, indent=1)[:6000])
print("checks:", json.dumps(doc["checks"], indent=1)[:4000])
print("items by kind:", doc["summary"]["items_by_kind"])
assert not errs
assert doc["mode"] == "live"
assert "scope.source_arch" in doc["summary"]["blockers"], doc["summary"]
assert src["cpu"]["source"] == "cpuid", src["cpu"]
assert all(h.get("state") in ("clean", "replayed") for h in src["hives"].values()), src["hives"]
