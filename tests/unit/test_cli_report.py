"""CLI and report rendering on the synthetic tree."""
import json

from tests import synth
from x2x.cli import main


def test_assess_cli_outputs_and_exit_codes(tmp_path, capsys):
    root = synth.build_tree(tmp_path / "vol")
    out = tmp_path / "out"
    rc = main(["assess", "--root", str(root), "--json", str(out / "a.json"), "--html", str(out / "a.html")])
    assert rc == 0
    text = capsys.readouterr().out
    assert "VERDICT: OK" in text and "Won't work after converting:" in text
    doc = json.loads((out / "a.json").read_text(encoding="utf-8"))
    assert doc["schema"] == "x2x.assessment" and doc["generated_at"] is None
    html = (out / "a.html").read_text(encoding="utf-8")
    assert html.startswith("<!DOCTYPE html>") and "Acme Filter" in html and "<script" not in html
    # same input, same bytes
    main(["assess", "--root", str(root), "--html", str(out / "b.html"), "--quiet"])
    assert (out / "b.html").read_text(encoding="utf-8") == html


def test_assess_cli_blocked_and_errors(tmp_path, capsys):
    root = synth.build_tree(tmp_path / "vol", hibernated=True)
    assert main(["assess", "--root", str(root), "--quiet"]) == 2
    assert main(["assess", "--root", str(tmp_path / "nope")]) == 1
    assert main(["assess"]) == 1


def test_html_escapes_untrusted_names(tmp_path):
    from x2x.report.render import render_html
    doc = {"verdict": "ok", "tool": {"version": "t"}, "mode": "offline", "generated_at": None, "notes": ["<b>n</b>"],
           "source": {"windows_found": True, "os": {}, "identity": {"computer_name": "<img src=x>"}},
           "checks": [{"id": "a.b", "status": "pass", "message": "<script>x</script>"}],
           "items": [{"id": "app:x", "kind": "application", "name": "<svg onload=1>", "reason_code": "app.win32",
                      "outcome": "migrates", "reason": "r", "alternatives": []}]}
    h = render_html(doc)
    assert "<script>x" not in h and "<svg" not in h and "<img" not in h and "&lt;svg onload=1&gt;" in h
