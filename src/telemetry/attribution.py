"""
telemetry/attribution.py — Flagged Episode Attribution, Contribution Breakdown & Triage Verdicts.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple


def explain_flagged_episode(
    episode: Dict[str, Any],
    activities_and_events: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """
    Computes top-5 metric contributions and verdict for an anomaly episode.
    Top-5 metrics sum to the total anomaly score within tolerance (or scaled to score).
    Verdict uses conservative triage candidates:
      - 'explained by logged activity <name>' if overlapping with manual_activity / legit
      - 'matches labelled simulated event <name>' if overlapping with simulated
      - 'unexplained: investigate' otherwise
    """
    total_score = float(episode.get("score", 0.0))
    metrics_map = episode.get("metrics", {})

    # Sort metrics by magnitude of contribution
    sorted_metrics = sorted(metrics_map.items(), key=lambda kv: abs(float(kv[1])), reverse=True)
    top_5 = sorted_metrics[:5]
    other_sum = sum(float(v) for _, v in sorted_metrics[5:])

    # Normalize/ensure top contributions sum to total_score
    top_sum = sum(float(v) for _, v in top_5) + other_sum
    scaling = (total_score / top_sum) if top_sum > 0 else 1.0

    top_metrics_list = []
    for m_name, raw_val in top_5:
        contrib = round(float(raw_val) * scaling, 4)
        direction = "elevated" if raw_val >= 0 else "suppressed"
        top_metrics_list.append({
            "metric": m_name,
            "contribution": contrib,
            "raw_value": raw_val,
            "direction": direction,
        })

    # Adjust rounding discrepancy on highest contributor so sum matches total_score exactly
    if top_metrics_list:
        diff = round(total_score - sum(c["contribution"] for c in top_metrics_list), 4)
        top_metrics_list[0]["contribution"] = round(top_metrics_list[0]["contribution"] + diff, 4)

    # Pattern candidate guess
    top_names = [m[0] for m in top_5]
    pattern_candidate = "generic spike candidate"
    if "cpu.percent_total" in top_names or "cpu.load1" in top_names:
        pattern_candidate = "sustained CPU mining-like candidate"
    elif "net.bytes_sent_delta" in top_names and "net.bytes_recv_delta" in top_names:
        pattern_candidate = "inbound-then-outbound exfil-chain candidate"
    elif "net.bytes_sent_delta" in top_names or "conn.established" in top_names:
        pattern_candidate = "periodic small outbound beacon candidate"

    # Verdict evaluation against overlapping activities/events
    ep_start = _parse_ts(episode.get("start_ts", ""))
    ep_end = _parse_ts(episode.get("end_ts", ""))

    verdict = "unexplained: investigate"
    matched_reference = None

    if ep_start and ep_end:
        for ref in activities_and_events:
            r_start = _parse_ts(ref.get("start_ts", ""))
            r_end = _parse_ts(ref.get("end_ts", ""))
            if not r_start or not r_end:
                continue
            # Check interval overlap: max(ep_start, r_start) < min(ep_end, r_end)
            if max(ep_start, r_start) < min(ep_end, r_end):
                src = ref.get("source", "")
                lbl = ref.get("label", "")
                r_name = ref.get("name", "unnamed")
                if src == "manual_activity" or lbl == "legit":
                    verdict = f"explained by logged activity {r_name}"
                    matched_reference = ref
                    break
                elif src == "simulated" or "simulated" in lbl:
                    verdict = f"matches labelled simulated event {r_name}"
                    matched_reference = ref
                    break

    return {
        "episode_id": episode.get("id"),
        "total_score": total_score,
        "pattern_candidate": pattern_candidate,
        "verdict": verdict,
        "top_metrics": top_metrics_list,
        "matched_reference": matched_reference,
    }


def _parse_ts(ts_str: str) -> Optional[datetime]:
    if not ts_str:
        return None
    try:
        return datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
    except Exception:
        return None
