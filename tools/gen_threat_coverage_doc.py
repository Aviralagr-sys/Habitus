#!/usr/bin/env python3
"""
tools/gen_threat_coverage_doc.py: write docs/THREAT_COVERAGE.md from src/telemetry/threat_coverage.yaml (the one source of truth).

  python tools/gen_threat_coverage_doc.py           # rewrite the doc
  python tools/gen_threat_coverage_doc.py --check   # exit 1 if the doc is out of date (tests/test_threat_coverage.py does the same)
"""
from __future__ import annotations

import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src" / "telemetry" / "threat_coverage.yaml"
OUT = ROOT / "docs" / "THREAT_COVERAGE.md"
LABEL = {"detects": "Detected", "partial": "Partly", "none": "Not covered"}


def render(data: dict) -> str:
    items = [it for g in data["groups"] for it in g["items"]]
    n = {k: sum(1 for it in items if it["status"] == k) for k in LABEL}
    out = [
        "# What Habitus protects you from (and what it does not)", "",
        "Generated from `src/telemetry/threat_coverage.yaml` by `tools/gen_threat_coverage_doc.py`. "
        "`tests/test_threat_coverage.py` checks that every rule named here exists, that every claim cites tests that exist, and that this file is up to date. "
        "The same list is shown on the Security page.", "",
        "Habitus warns about suspicious activity. It is **not** an antivirus and cannot promise protection from every attack.", "",
        f"**{n['detects']} detected, {n['partial']} partly, {n['none']} not covered.**", "",
    ]
    for g in data["groups"]:
        out += ["", f"## {g['title']}", ""]
        for it in g["items"]:
            out += [f"### {it['threat']} - {LABEL[it['status']]}", f"- **How:** {it['how']}", f"- **Limits:** {it['limits']}", f"- **What you can do:** {it['action']}"]
            if it.get("rules"):
                out.append("- **Rules:** " + ", ".join(it["rules"]))
            if it.get("tests"):
                out.append("- **Tests:** " + ", ".join(f"`{t}`" for t in it["tests"]))
            out.append("")
    return "\n".join(out).rstrip() + "\n"


def main(argv=None) -> int:
    text = render(yaml.safe_load(SRC.read_text(encoding="utf-8")))
    if "--check" in (argv if argv is not None else sys.argv[1:]):
        return 0 if OUT.read_text(encoding="utf-8") == text else 1
    OUT.write_text(text, encoding="utf-8", newline="\n")
    print(f"wrote {OUT.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
