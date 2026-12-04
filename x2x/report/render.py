"""Render an assessment document as plain text (terminal) or a self-contained HTML
report for the customer. Deterministic: same document in, same bytes out."""
from __future__ import annotations

import html
from collections import defaultdict

VERDICT_TEXT = {
    "ok": ("This PC can be converted to 64-bit Windows 10.", "ok"),
    "ok_with_warnings": ("This PC can be converted. Read the notes below first.", "warn"),
    "needs_live_check": ("This PC can probably be converted, but some facts must be confirmed on the running PC "
                         "(run 'x2x assess --live' on it).", "warn"),
    "blocked": ("This PC can't be converted as it is. See 'Blocking problems' below.", "bad"),
}
KIND_LABEL = {
    "application": "Applications", "service": "Services", "driver": "Drivers", "plugin": "Add-ins and plugins",
    "printer": "Printers", "task": "Scheduled tasks", "startup": "Startup entries", "odbc": "ODBC data sources",
    "environment": "Environment settings", "uwp": "Store apps", "network": "Network settings", "sxs": "Shared runtimes",
    "program16": "16-bit programs",
}
OUTCOME_LABEL = {
    "needs_action": "Do this before converting",
    "wont_work": "Won't work after converting",
    "migrates_with_caveats": "Comes across, with caveats",
    "migrates": "Comes across",
    "info": "For information",
}
OUTCOME_ORDER = ["needs_action", "wont_work", "migrates_with_caveats", "migrates", "info"]
KIND_ORDER = ["application", "program16", "uwp", "driver", "service", "plugin", "printer", "task", "startup", "sxs",
              "odbc", "network", "environment"]


def _kinds(group: dict) -> list[str]:
    return sorted(group, key=lambda k: (KIND_ORDER.index(k) if k in KIND_ORDER else 99, k))


def _src_line(doc: dict) -> str:
    s = doc.get("source") or {}
    o = s.get("os") or {}
    ident = s.get("identity") or {}
    if not s.get("windows_found"):
        return "No Windows installation found"
    return (f"{ident.get('computer_name') or '?'}: {o.get('product_name') or 'Windows'} "
            f"{o.get('display_version') or ''} ({o.get('arch') or '?'}), build {o.get('build')}.{o.get('ubr')}").replace("  ", " ")


def _group(items: list[dict]) -> dict[str, dict[str, list[dict]]]:
    g: dict[str, dict[str, list[dict]]] = defaultdict(lambda: defaultdict(list))
    for it in items:
        g[it["outcome"]][it["kind"]].append(it)
    return g


def render_text(doc: dict) -> str:
    out = []
    msg, _ = VERDICT_TEXT[doc["verdict"]]
    out.append(f"x2x assessment ({doc['tool']['version']}, {doc['mode']})")
    out.append(_src_line(doc))
    out.append("")
    out.append(f"VERDICT: {doc['verdict'].upper()}: {msg}")
    out.append("")
    width = max((len(c["id"]) for c in doc["checks"]), default=10)
    out.append("Checks:")
    for c in doc["checks"]:
        out.append(f"  [{c['status'].upper():7s}] {c['id']:{width}s}  {c['message']}")
    g = _group(doc["items"])
    for oc in OUTCOME_ORDER:
        if oc not in g:
            continue
        out.append("")
        out.append(f"{OUTCOME_LABEL[oc]}:")
        for kind in _kinds(g[oc]):
            its = sorted(g[oc][kind], key=lambda i: i["name"].lower())
            out.append(f"  {KIND_LABEL.get(kind, kind)} ({len(its)})")
            for it in its:
                line = f"    - {it['name']}"
                if it.get("publisher"):
                    line += f" [{it['publisher']}]"
                if oc != "migrates":
                    line += f": {it['reason']}"
                out.append(line)
                if oc in ("wont_work", "needs_action") and it["alternatives"]:
                    out.append(f"        alternatives: {'; '.join(it['alternatives'])}")
    if doc.get("notes"):
        out.append("")
        out.append("Notes:")
        out += [f"  - {n}" for n in doc["notes"]]
    return "\n".join(out) + "\n"


_CSS = """
body{font:15px/1.45 system-ui,-apple-system,"Segoe UI",sans-serif;color:#1d2125;max-width:60rem;margin:2rem auto;padding:0 1rem}
h1{font-size:1.5rem;margin:0 0 .25rem}h2{font-size:1.15rem;margin:2rem 0 .5rem;border-bottom:1px solid #d0d4d9;padding-bottom:.25rem}
h3{font-size:1rem;margin:1rem 0 .25rem}.sub{color:#5a6470;margin:0 0 1rem}
.verdict{padding:.9rem 1rem;border-radius:6px;font-weight:600;margin:1rem 0}
.ok{background:#e6f4ea;border-left:5px solid #1e7d34}.warn{background:#fff6e0;border-left:5px solid #b07800}
.bad{background:#fdeaea;border-left:5px solid #b3261e}
table{border-collapse:collapse;width:100%;font-size:.9rem}td,th{text-align:left;padding:.3rem .5rem;border-bottom:1px solid #e3e6ea;vertical-align:top}
th{color:#5a6470;font-weight:600}.st{font-weight:600;white-space:nowrap}.st-pass{color:#1e7d34}.st-fail{color:#b3261e}
.st-warn,.st-unknown{color:#8a5a00}.st-skip,.st-info{color:#5a6470}
ul{margin:.25rem 0 .75rem;padding-left:1.25rem}li{margin:.15rem 0}.why{color:#3b444d}.alt{color:#5a6470;font-size:.9rem}
.pub{color:#5a6470}footer{margin-top:2.5rem;color:#5a6470;font-size:.85rem}
@media print{body{margin:0}.verdict{border:1px solid #888}}
"""


def render_html(doc: dict) -> str:
    e = html.escape
    msg, cls = VERDICT_TEXT[doc["verdict"]]
    p = ["<!DOCTYPE html>", '<html lang="en"><head><meta charset="utf-8">',
         '<meta name="viewport" content="width=device-width, initial-scale=1">',
         f"<title>64-bit Windows conversion assessment: {e(_src_line(doc))}</title>", f"<style>{_CSS}</style></head><body>",
         "<h1>64-bit Windows conversion assessment</h1>", f'<p class="sub">{e(_src_line(doc))}</p>',
         f'<div class="verdict {cls}">{e(msg)}</div>']
    fails = [c for c in doc["checks"] if c["status"] == "fail"]
    if fails:
        p.append("<h2>Blocking problems</h2><ul>")
        p += [f"<li>{e(c['message'])}</li>" for c in fails]
        p.append("</ul>")
    warns = [c for c in doc["checks"] if c["status"] in ("warn", "unknown")]
    if warns:
        p.append("<h2>Please check</h2><ul>")
        p += [f"<li>{e(c['message'])}</li>" for c in warns]
        p.append("</ul>")
    g = _group(doc["items"])
    for oc in OUTCOME_ORDER:
        if oc not in g:
            continue
        p.append(f"<h2>{e(OUTCOME_LABEL[oc])}</h2>")
        for kind in _kinds(g[oc]):
            its = sorted(g[oc][kind], key=lambda i: i["name"].lower())
            p.append(f"<h3>{e(KIND_LABEL.get(kind, kind))} ({len(its)})</h3><ul>")
            for it in its:
                li = f"<li><strong>{e(it['name'])}</strong>"
                if it.get("publisher"):
                    li += f' <span class="pub">({e(it["publisher"])})</span>'
                if oc != "migrates":
                    li += f'<br><span class="why">{e(it["reason"])}</span>'
                if oc in ("wont_work", "needs_action") and it["alternatives"]:
                    li += f'<br><span class="alt">Options: {e("; ".join(it["alternatives"]))}</span>'
                p.append(li + "</li>")
            p.append("</ul>")
    p.append("<h2>Technical checks</h2><table><thead><tr><th>Check</th><th>Result</th><th>Details</th></tr></thead><tbody>")
    for c in doc["checks"]:
        p.append(f'<tr><td>{e(c["id"])}</td><td class="st st-{e(c["status"])}">{e(c["status"])}</td><td>{e(c["message"])}</td></tr>')
    p.append("</tbody></table>")
    if doc.get("notes"):
        p.append("<h2>Notes</h2><ul>" + "".join(f"<li>{e(n)}</li>" for n in doc["notes"]) + "</ul>")
    gen = f" on {e(doc['generated_at'])}" if doc.get("generated_at") else ""
    p.append(f"<footer>Generated by x2x {e(doc['tool']['version'])} ({e(doc['mode'])} assessment){gen}. "
             "Nothing on the PC was changed by this assessment.</footer></body></html>")
    return "\n".join(p) + "\n"
