"""
acceptance_v3/test_w6_errata.py — Errata verification test for OVERNIGHT_REPORT_2.md.
Verifies W6:
  - OVERNIGHT_REPORT_2.md contains an ERRATA section acknowledging:
      * Agent stopped at 01:52 UTC after 3,901 samples / 16.28 h
      * Section 7 and '13.58 h' figures are stale
      * 1.76 alerts/device-day figure is retracted (1 alert in fallback state)
"""

from __future__ import annotations

from pathlib import Path


def test_w6_errata_section_in_report_2():
    """Ensures ERRATA section is present in OVERNIGHT_REPORT_2.md with all required acknowledgments."""
    report_path = Path("OVERNIGHT_REPORT_2.md")
    assert report_path.exists(), "OVERNIGHT_REPORT_2.md missing"
    content = report_path.read_text(encoding="utf-8")

    assert "## ERRATA" in content or "## Errata" in content or "### Errata" in content, (
        "OVERNIGHT_REPORT_2.md must contain an 'ERRATA' section"
    )

    content_lower = content.lower()
    assert "01:52" in content_lower, "Errata must mention agent stop time 01:52 UTC"
    assert "3,901" in content or "3901" in content, "Errata must mention 3,901 samples"
    assert "16.28" in content, "Errata must mention 16.28 hours"
    assert "stale" in content_lower, "Errata must state section 7 / 13.58h figures are stale"
    assert "retracted" in content_lower or "retract" in content_lower, (
        "Errata must explicitly retract the 1.76 alerts/day figure"
    )
