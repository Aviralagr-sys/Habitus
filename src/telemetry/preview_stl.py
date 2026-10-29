"""
telemetry/preview_stl.py — Hourly Cycle (Period 12) STL Preview Decomposition.
Clearly labelled as PREVIEW only; isolated from daily SARIMA and alert tiers.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Union
import numpy as np
import pandas as pd
from statsmodels.tsa.seasonal import STL


def compute_hourly_preview_stl(
    timestamps: List[str],
    values: List[float],
    period: int = 12,
    output_file: Optional[Union[str, Path]] = None,
) -> Dict[str, Any]:
    """
    Computes an hourly STL preview on 5-min binned observations (period 12 = 1 hour).
    Requires at least 2 complete periods (>= 24 bins, recommended >= 48 bins).
    Outputs distinct preview artifacts clearly marked as PREVIEW only.
    """
    if len(values) < 24:
        raise ValueError(f"Insufficient observations for hourly preview: {len(values)} < 24 bins")

    # Handle NaNs via linear interpolation for preview
    s = pd.Series(values, dtype=float)
    s_interp = s.interpolate(method="linear").bfill().ffill()

    res = STL(s_interp, period=period, seasonal=7, robust=True).fit()

    preview_payload = {
        "is_preview": True,
        "disclaimer": "PREVIEW: hourly cycle (period 12), not the daily model, not used for alert decisions",
        "period": period,
        "timestamps": timestamps,
        "observed": [round(float(v), 4) if pd.notna(v) else None for v in s],
        "trend": [round(float(v), 4) for v in res.trend],
        "seasonal": [round(float(v), 4) for v in res.seasonal],
        "residual": [round(float(v), 4) for v in res.resid],
    }

    if output_file:
        out_p = Path(output_file)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(preview_payload, indent=2), encoding="utf-8")

    return preview_payload
