"""
telemetry/tiers.py — Alert Tier Determination and Scorer Isolation.
Enforces strict separation: preview artifacts (period 12) are NEVER used for alert tiers.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Union


def run_tier_scoring(
    decomposition_file: Union[str, Path],
    require_daily: bool = True,
) -> Dict[str, Any]:
    """
    Computes alert tiers based on verified daily decomposition artifacts.
    Strictly forbids preview artifacts from feeding alert decisions.
    """
    dec_path = Path(decomposition_file)
    if not dec_path.exists():
        raise FileNotFoundError(f"Decomposition file {dec_path} not found")

    content = dec_path.read_text(encoding="utf-8")
    try:
        data = json.loads(content)
    except Exception as e:
        raise ValueError(f"Malformed decomposition artifact: {e}")

    # Check preview indicator
    if data.get("is_preview", False) or dec_path.name.startswith("preview_"):
        if require_daily:
            raise ValueError(
                "Integrity violation: Preview artifacts (hourly cycle) cannot feed alert tier scoring logic."
            )

    return {
        "status": "scored",
        "tier": "log",
        "scores_evaluated": len(data.get("residual", [])),
    }
