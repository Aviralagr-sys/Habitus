"""
telemetry/transform.py — Utilities for time series gap preservation and matrix transformation.
"""
from datetime import datetime, timedelta
from typing import List, Dict, Any, Optional


def format_timeline_series_with_gaps(
    bins: List[Dict[str, Any]],
    expected_step_minutes: int = 5
) -> List[Dict[str, Any]]:
    """
    Ensures missing time bins produce explicit null entries rather than
    allowing frontend charts to draw misleading interpolated splines across data outages.
    """
    if not bins or len(bins) <= 1:
        return list(bins)

    result: List[Dict[str, Any]] = []
    step_delta = timedelta(minutes=expected_step_minutes)
    gap_threshold = timedelta(minutes=expected_step_minutes * 1.5)

    def parse_ts(ts_val: Any) -> Optional[datetime]:
        if isinstance(ts_val, datetime):
            return ts_val
        if isinstance(ts_val, str):
            try:
                return datetime.fromisoformat(ts_val.replace("Z", "+00:00"))
            except Exception:
                pass
        return None

    sorted_bins = sorted(bins, key=lambda b: str(b.get("ts", "")))

    for i, current in enumerate(sorted_bins):
        result.append(current)
        if i == len(sorted_bins) - 1:
            break

        nxt = sorted_bins[i + 1]
        t0 = parse_ts(current.get("ts"))
        t1 = parse_ts(nxt.get("ts"))

        if t0 and t1 and (t1 - t0) > gap_threshold:
            curr_gap_ts = t0 + step_delta
            while curr_gap_ts < t1:
                iso_ts = curr_gap_ts.isoformat().replace("+00:00", "Z")
                result.append({
                    "ts": iso_ts,
                    "val": None,
                    "is_gap": True,
                })
                curr_gap_ts += step_delta

    return result
