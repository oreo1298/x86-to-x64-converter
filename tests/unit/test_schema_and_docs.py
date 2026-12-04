"""The assessment schema contract and the honesty rules (LIMITATIONS.md documents every code)."""
import json
import re
from pathlib import Path

from tests.minischema import validate
from x2x.assess.reasons import CHECK_REASONS, ITEM_REASONS

ROOT = Path(__file__).resolve().parents[2]
SCHEMA = json.loads((ROOT / "x2x" / "schema" / "assessment-v1.schema.json").read_text())


def test_golden_assessment_matches_schema():
    doc = json.loads((ROOT / "tests" / "golden" / "assess-synth.json").read_text(encoding="utf-8"))
    assert validate(doc, SCHEMA) == []


def test_blocked_assessments_match_schema(tmp_path):
    from tests import synth
    from x2x.assess.run import assess
    from x2x.core.srcview import SourceView
    root = synth.build_tree(tmp_path / "v", system_kw={"arch": "AMD64", "firmware": 2, "pending": True}, hibernated=True,
                            software_kw={"edition": "ServerStandard"})
    doc = assess(SourceView(str(root)), generated_at="2026-01-01T00:00:00Z")
    assert doc["verdict"] == "blocked"
    assert validate(doc, SCHEMA) == []
    empty = tmp_path / "empty"
    empty.mkdir()
    assert validate(assess(SourceView(str(empty))), SCHEMA) == []


def test_validator_catches_errors():
    assert validate({"schema": "nope"}, SCHEMA)
    bad_item = {"id": "x:y", "kind": "spaceship", "name": "n", "reason_code": "a.b", "outcome": "wont_work", "reason": "", "alternatives": []}
    assert validate(bad_item, SCHEMA["properties"]["items"]["items"])


def test_item_kinds_and_outcomes_in_schema():
    outcomes = set(SCHEMA["properties"]["items"]["items"]["properties"]["outcome"]["enum"])
    for code, (cat, reason, alts) in ITEM_REASONS.items():
        assert cat in outcomes, code
        assert re.fullmatch(r"[a-z0-9_]+\.[a-z0-9_]+", code), code
        assert reason.endswith("."), code


def test_limitations_documents_every_wont_work_and_blocker_code():
    text = (ROOT / "LIMITATIONS.md").read_text(encoding="utf-8")
    documented = set(re.findall(r"`([a-z0-9_]+\.[a-z0-9_]+)`", text))
    missing_items = sorted(c for c, (cat, _, _) in ITEM_REASONS.items() if cat in ("wont_work", "migrates_with_caveats") and c not in documented)
    missing_checks = sorted(c for c in CHECK_REASONS if c not in documented)
    assert not missing_items, f"LIMITATIONS.md lacks item codes: {missing_items}"
    assert not missing_checks, f"LIMITATIONS.md lacks check codes: {missing_checks}"
