#!/usr/bin/env python3
"""Generate docs/CONTROLS.md from the control catalog.

Usage: .venv/bin/python scripts/gen-controls-doc.py [--check]
  --check  exit 1 if docs/CONTROLS.md is out of date (CI)
"""
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
FILES = ROOT / "collections/ansible_collections/v1k0d3n/ocp_pqc/roles/assess/files"
OUT = ROOT / "docs/CONTROLS.md"


def main():
    cat = yaml.safe_load((FILES / "catalog.yml").read_text())
    fws = yaml.safe_load((FILES / "frameworks.yml").read_text())["frameworks"]
    vulns = yaml.safe_load((FILES / "vulnerabilities.yml").read_text())["vulnerabilities"]
    lines = [
        "# Controls",
        "",
        "Generated from `roles/assess/files/catalog.yml` (catalog %s) by"
        " `just controls`. Do not edit by hand." % cat["catalog_version"],
        "",
        "| Control | Title | Severity | Scored | Applies to |",
        "|---|---|---|---|---|",
    ]
    for c in cat["controls"]:
        ap = c.get("applies_to") or {}
        scope = []
        if ap.get("majors"):
            scope.append("OpenShift " + ", ".join("%s.x" % m for m in ap["majors"]))
        if ap.get("frameworks"):
            scope.append("when " + ", ".join(fws[f]["name"] for f in ap["frameworks"]) + " is selected")
        lines.append("| [%s](#%s) | %s | %s | %s | %s |" % (
            c["id"], c["id"].lower(), c["title"], c["severity"], "yes" if c.get("scored", True) else "no",
            "; ".join(scope) or "all"))
    for c in cat["controls"]:
        r = c["remediation"]
        lines += ["", "## %s" % c["id"], "", "**%s** · severity %s · %s" % (c["title"], c["severity"], c["category"]), "",
                  "- **Checks:** " + c["checks"],
                  "- **Why it matters:** " + c["rationale"],
                  "- **Impact while open:** " + c["impact"],
                  "- **Fix:** " + r["summary"] + (" (%s)" % r["step"] if r.get("step") else ""),
                  "- **Disruption:** " + r["disruption"],
                  "- **Rollback:** " + r["rollback"]]
        if r.get("commands"):
            lines += ["", "```sh"] + r["commands"] + ["```"]
        lines += ["", "References:", ""]
        lines += ["- %s %s: %s" % (fws[x["framework"]]["name"], x["ref"], x["note"]) for x in c["references"]]
        if c.get("deadlines"):
            lines += ["", "Deadlines:", ""]
            lines += ["- %s: %s (%s)" % (d["date"], d["applies"], d["source"]) for d in c["deadlines"]]
    lines += ["", "## Known weaknesses called out in findings", "", "| Id | Name | CVE | Summary |", "|---|---|---|---|"]
    for k, v in vulns.items():
        lines.append("| %s | %s | %s | %s |" % (k, v["name"], ", ".join(v["cve"]) or "-", v["summary"]))
    lines += ["", "## Frameworks", "", "| Id | Name | Status | Source |", "|---|---|---|---|"]
    for k, v in fws.items():
        lines.append("| `%s` | %s: %s | %s | %s |" % (k, v["name"], v["title"], v["status"], v["url"]))
    text = "\n".join(lines) + "\n"
    if "--check" in sys.argv:
        if not OUT.exists() or OUT.read_text() != text:
            print("docs/CONTROLS.md is out of date: run `just controls`")
            return 1
        print("docs/CONTROLS.md is up to date")
        return 0
    OUT.parent.mkdir(exist_ok=True)
    OUT.write_text(text)
    print("wrote docs/CONTROLS.md")
    return 0


if __name__ == "__main__":
    sys.exit(main())
