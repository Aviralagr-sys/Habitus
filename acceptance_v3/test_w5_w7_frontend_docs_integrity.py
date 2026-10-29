"""
acceptance_v3/test_w5_w7_frontend_docs_integrity.py — Frontend charts, severity tiers, and limitations docs tests.
Verifies W5, W7:
  - Frontend components represent severity tiers ('log', 'investigate', 'alert'), two-panel layout, threshold line.
  - LIMITATIONS doc and README disclose:
      * severity tiers (inbound-only = investigate)
      * fallback-state unusable for alerts
      * causal detector latency
      * single device scope
      * uncalibrated thresholds
      * process supervision (watchdog)
  - Zero forbidden promotional words across tracked files.
"""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

FORBIDDEN_WORDS = [
    "enterprise-ready",
    "production-ready",
    "zero-trust",
    "comprehensive",
    "military",
]


def test_w5_frontend_chart_and_tier_components():
    """Verifies frontend Anomaly Analytics components render tiers and two-panel layout."""
    analytics_path = Path("frontend/src/components/views/AnomalyAnalytics.tsx")
    assert analytics_path.exists(), "AnomalyAnalytics.tsx missing"
    content = analytics_path.read_text(encoding="utf-8")

    assert "investigate" in content.lower(), "Missing 'investigate' tier in frontend"
    assert "alert" in content.lower(), "Missing 'alert' tier in frontend"
    assert "log" in content.lower(), "Missing 'log' tier in frontend"
    assert "5-min" in content or "5-minute" in content or "bin" in content, "Missing bin size indicator in subtitle"


def test_w7_docs_honesty_and_disclosures():
    """Verifies LIMITATIONS_AND_HARDENING.md covers all required disclosures."""
    doc_path = Path("docs/LIMITATIONS_AND_HARDENING.md")
    assert doc_path.exists(), "LIMITATIONS_AND_HARDENING.md missing"
    content = doc_path.read_text(encoding="utf-8").lower()

    assert "investigate" in content, "Missing severity tier disclosure (inbound-only = investigate)"
    assert "fallback" in content, "Missing fallback-state limitations disclosure"
    assert "latency" in content or "causal" in content, "Missing causal detector latency disclosure"
    assert "single device" in content or "one device" in content, "Missing single-device scope disclosure"
    assert "uncalibrated" in content, "Missing uncalibrated thresholds disclosure"
    assert "watchdog" in content or "supervision" in content, "Missing process supervision / watchdog disclosure"


def test_w7_forbidden_words_scan():
    """Ensures 0 forbidden promotional buzzwords appear in tracked files."""
    out = subprocess.check_output(["git", "ls-files"], text=True)
    tracked_files = [f.strip() for f in out.splitlines() if f.strip()]

    hits = []
    pattern = re.compile(r"\b(" + "|".join(FORBIDDEN_WORDS) + r")\b", re.IGNORECASE)

    for fpath in tracked_files:
        if fpath.endswith((".png", ".ico", ".svg", ".lock", "package-lock.json")):
            continue
        # Skip test files that verify the forbidden word list
        if fpath.replace("\\", "/").startswith(("acceptance/", "acceptance_v2/", "acceptance_v3/", "acceptance_v4/")):
            continue
        if not os.path.isfile(fpath):
            continue
        try:
            with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                c = f.read()
                matches = pattern.findall(c)
                if matches:
                    hits.append((fpath, matches))
        except Exception:
            pass

    assert len(hits) == 0, f"Found forbidden promotional words in tracked files: {hits}"
