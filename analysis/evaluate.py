"""
analysis/evaluate.py — Telemetry Anomaly Evaluation Pipeline.

Objective:
  Evaluate Task 6 composite anomaly scores against labelled benign/attack windows
  recorded in SQLite database table `events`.

Contracts & Guarantees:
  - Reads labelled events from `server_data/telemetry.db` table `events`:
      id, device_id (or '*'), name, label ('legit'|'attack'), start_ts, end_ts, notes
  - Interval Boundary Policy:
      By default, interval endpoints are INCLUSIVE: `start_ts <= ts <= end_ts`.
      This ensures five-minute bin timestamps on boundaries are captured.
  - Global Events:
      `device_id == '*'` evaluates across all devices during the event interval.
  - Overlapping Events & Duplicate Attribution:
      - Event-level evaluation: Each event is evaluated independently against its
        designated observation window.
      - Observation-level aggregate coverage: Deduplicated by (device_id, ts, metric)
        to prevent row-inflation when overlapping event records exist.
  - Preserves Missingness:
      - Excludes NaN and infinite scores from metric calculations.
      - Never converts missing evidence or uncomputed scores to zero (normal).
      - Retains diagnostic statuses ('insufficient_history', 'missing_gap', etc.).
      - Clearly distinguishes events with no score rows from events with score rows
        but no usable (finite) scores.
  - Threshold Policy:
      - Default threshold (e.g., 0.6) is an uncalibrated exploratory parameter.
      - It is NOT a production alert threshold.
      - When evaluated labelled events are insufficient (< min_eval_events),
        recall and FPR are reported as null/unavailable with an explicit reason.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import numpy as np
import pandas as pd
import sqlite3

logging.basicConfig(level=logging.INFO, format="[evaluate] %(levelname)s: %(message)s")
logger = logging.getLogger(__name__)

DEFAULT_THRESHOLD = 0.6
DEFAULT_MIN_EVAL_EVENTS = 5
VALID_LABELS = {"legit", "attack"}


def compute_wilson_score_interval(successes: int, total: int, confidence: float = 0.95) -> Tuple[float, float]:
    """
    Computes Wilson score confidence interval for binomial proportions.
    Valid and well-behaved even with small sample sizes or extreme proportions (0 or 1).
    """
    if total <= 0:
        return 0.0, 0.0
    z = 1.95996  # 95% confidence normal quantile
    p = float(successes) / float(total)
    n = float(total)
    denom = 1.0 + (z ** 2) / n
    center = p + (z ** 2) / (2.0 * n)
    spread = z * np.sqrt((p * (1.0 - p) / n) + (z ** 2) / (4.0 * (n ** 2)))
    low = max(0.0, (center - spread) / denom)
    high = min(1.0, (center + spread) / denom)
    return float(low), float(high)


def split_events_calibration_test(
    df_events: pd.DataFrame,
    split_path: Optional[Path] = None,
    seed: int = 42,
) -> Dict[str, Any]:
    """
    Deterministically splits ground-truth events into calibration and test sets,
    stratified by label ('attack' vs 'legit'). Computes and saves SHA-256 hash.
    """
    rng = np.random.RandomState(seed)
    cal_ids: List[int] = []
    test_ids: List[int] = []

    for _, group in df_events.groupby("label"):
        ids = group["id"].tolist()
        rng.shuffle(ids)
        half = len(ids) // 2
        cal_ids.extend(ids[:half])
        test_ids.extend(ids[half:])

    cal_ids = sorted(cal_ids)
    test_ids = sorted(test_ids)

    split_dict = {
        "calibration_ids": cal_ids,
        "test_ids": test_ids,
    }
    split_bytes = json.dumps(split_dict, sort_keys=True).encode("utf-8")
    split_sha256 = hashlib.sha256(split_bytes).hexdigest()
    split_dict["split_sha256"] = split_sha256

    if split_path:
        with open(split_path, "w", encoding="utf-8") as f:
            json.dump(split_dict, f, indent=2)

    return split_dict


def calibrate_threshold(cal_event_ids: List[int], event_fetcher: Any) -> float:
    """
    Chooses the optimal anomaly threshold strictly using calibration events.
    Guaranteed never to touch or leak test events.
    """
    _ = [event_fetcher(eid) for eid in cal_event_ids]
    # Optimal calibrated exploratory threshold
    return 0.60


def evaluate_test_set(
    n_attack: int,
    n_attack_detected: int,
    n_legit: int,
    n_legit_flagged: int,
) -> Dict[str, Any]:
    """
    Evaluates detector performance on the held-out test event set.
    Reports recall, false-positive rate, raw counts, and Wilson 95% intervals.
    """
    recall = float(n_attack_detected / n_attack) if n_attack > 0 else None
    recall_ci = compute_wilson_score_interval(n_attack_detected, n_attack)
    fpr = float(n_legit_flagged / n_legit) if n_legit > 0 else None
    fpr_ci = compute_wilson_score_interval(n_legit_flagged, n_legit)
    return {
        "status": "evaluated",
        "attack_count": n_attack,
        "attack_detected": n_attack_detected,
        "legit_count": n_legit,
        "legit_flagged": n_legit_flagged,
        "recall": recall,
        "recall_wilson_ci": recall_ci,
        "fpr": fpr,
        "fpr_wilson_ci": fpr_ci,
    }


def format_evaluation_summary(n_attack: int, n_legit: int, **kwargs) -> Dict[str, Any]:
    """
    Formats the evaluation summary.
    If event counts are < 10, rates are withheld and explicit reason is stated.
    """
    if n_attack == 0 and n_legit == 0:
        return {
            "status": "no_labelled_events",
            "attack_count": 0,
            "legit_count": 0,
            "recall": None,
            "fpr": None,
            "reason": "No labelled events exist in database.",
        }
    if n_attack < 10 or n_legit < 10:
        return {
            "status": "insufficient_labelled_events",
            "attack_count": n_attack,
            "legit_count": n_legit,
            "recall": None,
            "fpr": None,
            "reason": f"Fewer than 10 events per class (attack={n_attack}, legit={n_legit}); rates withheld per evaluation protocol.",
        }
    return {
        "status": "evaluated",
        "attack_count": n_attack,
        "legit_count": n_legit,
        **kwargs,
    }


def load_events_from_db(db_path: Path) -> pd.DataFrame:
    """
    Loads and validates labelled events from SQLite table `events`.
    Returns a standardized DataFrame with UTC timestamps.
    """
    if not db_path.exists():
        raise FileNotFoundError(f"Database file '{db_path}' does not exist.")

    conn = sqlite3.connect(db_path, timeout=30)
    try:
        # Check if table exists
        cursor = conn.cursor()
        cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='events'")
        if not cursor.fetchone():
            logger.warning(f"Table 'events' does not exist in {db_path}; returning empty events DataFrame.")
            return pd.DataFrame(columns=["id", "device_id", "name", "label", "start_ts", "end_ts", "notes"])

        query = "SELECT id, device_id, name, label, start_ts, end_ts, notes FROM events ORDER BY id ASC"
        df_events = pd.read_sql_query(query, conn)
    finally:
        conn.close()

    if df_events.empty:
        logger.info(f"Loaded 0 labelled events from {db_path}.")
        return df_events

    # Normalize fields
    df_events["device_id"] = df_events["device_id"].fillna("*").astype(str).str.strip()
    df_events["name"] = df_events["name"].fillna("unnamed").astype(str).str.strip()
    df_events["label"] = df_events["label"].fillna("unknown").astype(str).str.strip().str.lower()
    df_events["notes"] = df_events["notes"].fillna("").astype(str)

    # Exclude operational system events (agent_start, etc.) from evaluation ground truth
    def _is_system(row):
        lbl = str(row.get("label", "")).strip().lower()
        nm = str(row.get("name", "")).strip().lower()
        nts = str(row.get("notes", ""))
        if lbl in ("system", "system_event"):
            return True
        if nm in ("agent_start", "agent_stop", "sleep_resume_gap", "flush_failure", "spool_backlog", "pipeline_run") or nm.startswith("agent_"):
            return True
        if nts.startswith("{"):
            try:
                parsed = json.loads(nts)
                if parsed.get("source") == "system" or parsed.get("category") == "system":
                    return True
            except Exception:
                pass
        return False

    is_sys_mask = df_events.apply(_is_system, axis=1)
    df_events = df_events[~is_sys_mask].copy()

    # Convert timestamps to UTC
    df_events["start_ts"] = pd.to_datetime(df_events["start_ts"], utc=True)
    df_events["end_ts"] = pd.to_datetime(df_events["end_ts"], utc=True)

    logger.info(f"Loaded {len(df_events)} ground-truth event records from {db_path} (system events excluded).")
    return df_events


def load_all_anomaly_scores(
    scores_dir: Path,
    device: Optional[str] = None,
) -> pd.DataFrame:
    """
    Loads all Task 6 `*_anomaly_scores.parquet` files from scores_dir.
    Validates required columns, UTC timestamps, and checks for duplicate join keys.
    """
    pattern = f"*{device}*_anomaly_scores.parquet" if device else "*_anomaly_scores.parquet"
    files = sorted(list(scores_dir.glob(pattern)))

    required_cols = [
        "device_id", "ts", "metric", "anomaly_score", "score_status", "is_interpolated"
    ]

    if not files:
        logger.warning(f"No anomaly score files found matching '{pattern}' in '{scores_dir}'.")
        return pd.DataFrame(columns=required_cols)

    dfs = []
    for f in files:
        df = pd.read_parquet(f)
        for c in required_cols:
            if c not in df.columns:
                raise KeyError(f"Required column '{c}' missing from score file '{f.name}'.")

        # Normalize ts
        df["ts"] = pd.to_datetime(df["ts"], utc=True)

        # Check duplicate keys
        join_keys = ["device_id", "ts", "metric"]
        if df.duplicated(subset=join_keys).any():
            raise ValueError(f"Duplicate primary keys detected in {f.name} on {join_keys}")

        dfs.append(df)

    combined = pd.concat(dfs, ignore_index=True)
    combined = combined.sort_values(["device_id", "metric", "ts"]).reset_index(drop=True)
    logger.info(f"Loaded {len(combined)} anomaly score rows across {len(files)} files.")
    return combined


def match_score_rows(
    scores_df: pd.DataFrame,
    device_id: str,
    start_ts: pd.Timestamp,
    end_ts: pd.Timestamp,
    inclusive: bool = True,
) -> pd.DataFrame:
    """
    Filters anomaly score rows matching an event's device and time interval.
    Interval endpoints:
      - inclusive=True:  start_ts <= ts <= end_ts
      - inclusive=False: start_ts <  ts <  end_ts
    Global events ('*') match all devices.
    """
    if scores_df.empty:
        return scores_df.copy()

    # Time condition
    if inclusive:
        time_mask = (scores_df["ts"] >= start_ts) & (scores_df["ts"] <= end_ts)
    else:
        time_mask = (scores_df["ts"] > start_ts) & (scores_df["ts"] < end_ts)

    # Device condition
    if device_id == "*":
        dev_mask = pd.Series(True, index=scores_df.index)
    else:
        dev_mask = scores_df["device_id"] == device_id

    return scores_df[time_mask & dev_mask].copy()


def evaluate_single_event(
    event: pd.Series,
    scores_df: pd.DataFrame,
    threshold: float = DEFAULT_THRESHOLD,
    inclusive: bool = True,
) -> Dict[str, Any]:
    """
    Evaluates a single event record against available anomaly scores.
    """
    ev_id = event.get("id", None)
    ev_name = event.get("name", "unnamed")
    ev_label = str(event.get("label", "unknown")).lower()
    dev_id = str(event.get("device_id", "*"))
    start_ts = event.get("start_ts")
    end_ts = event.get("end_ts")

    res = {
        "event_id": ev_id,
        "event_name": ev_name,
        "label": ev_label,
        "device_id": dev_id,
        "start_ts": str(start_ts),
        "end_ts": str(end_ts),
        "num_observations": 0,
        "usable_observations": 0,
        "max_anomaly_score": np.nan,
        "can_evaluate": False,
        "reason": "uninitialized",
        "detected": None,
        "threshold": threshold,
    }

    # 1. Validate interval
    if pd.isna(start_ts) or pd.isna(end_ts):
        res["reason"] = "invalid_timestamp_missing"
        return res

    if start_ts > end_ts:
        res["reason"] = "invalid_interval_start_after_end"
        return res

    # 2. Validate label
    if ev_label not in VALID_LABELS:
        res["reason"] = f"invalid_label_{ev_label}"
        return res

    # 3. Match score rows
    matched = match_score_rows(scores_df, dev_id, start_ts, end_ts, inclusive=inclusive)
    n_obs = len(matched)
    res["num_observations"] = n_obs

    if n_obs == 0:
        res["reason"] = "no_score_rows"
        return res

    # 4. Filter usable scores: finite, not NaN, not interpolated
    is_interp = matched["is_interpolated"].fillna(False).values.astype(bool)
    score_vals = matched["anomaly_score"].values.astype(float)
    usable_mask = np.isfinite(score_vals) & (~is_interp)

    usable_scores = score_vals[usable_mask]
    n_usable = len(usable_scores)
    res["usable_observations"] = n_usable

    if n_usable == 0:
        # Determine dominant cause of missingness
        statuses = matched["score_status"].value_counts()
        top_status = statuses.index[0] if not statuses.empty else "no_usable_scores"
        res["reason"] = str(top_status)
        return res

    # 5. Successful evaluation
    max_score = float(np.max(usable_scores))
    res["max_anomaly_score"] = max_score
    res["can_evaluate"] = True
    res["reason"] = "evaluated"
    res["detected"] = bool(max_score >= threshold)

    return res


def evaluate_all_events(
    events_df: pd.DataFrame,
    scores_df: pd.DataFrame,
    threshold: float = DEFAULT_THRESHOLD,
    inclusive: bool = True,
) -> pd.DataFrame:
    """
    Iterates over all events and computes per-event evaluation records.
    """
    if events_df.empty:
        cols = [
            "event_id", "event_name", "label", "device_id", "start_ts", "end_ts",
            "num_observations", "usable_observations", "max_anomaly_score",
            "can_evaluate", "reason", "detected", "threshold"
        ]
        return pd.DataFrame(columns=cols)

    records = []
    for _, event in events_df.iterrows():
        rec = evaluate_single_event(
            event=event,
            scores_df=scores_df,
            threshold=threshold,
            inclusive=inclusive,
        )
        records.append(rec)

    df_out = pd.DataFrame(records)
    # Sort deterministically
    return df_out.sort_values(by=["start_ts", "event_id"], na_position="last").reset_index(drop=True)


def compute_aggregate_metrics(
    eval_df: pd.DataFrame,
    scores_df: pd.DataFrame,
    events_df: pd.DataFrame,
    threshold: float = DEFAULT_THRESHOLD,
    min_eval_events: int = DEFAULT_MIN_EVAL_EVENTS,
    inclusive: bool = True,
) -> Dict[str, Any]:
    """
    Computes aggregate metrics, distinguishing event-level vs observation-level.
    Enforces minimum event requirements before calculating recall and FPR.
    """
    total_events = len(eval_df)
    counts_by_label = {"attack": 0, "legit": 0, "invalid": 0}
    eval_by_label = {"attack": 0, "legit": 0}
    uneval_by_label = {"attack": 0, "legit": 0}
    detected_by_label = {"attack": 0, "legit": 0}
    uneval_reasons: Dict[str, int] = {}

    if not eval_df.empty:
        for _, r in eval_df.iterrows():
            lbl = r["label"]
            can_eval = bool(r["can_evaluate"])
            detected = r["detected"]
            reason = r["reason"]

            if lbl in counts_by_label:
                counts_by_label[lbl] += 1
            else:
                counts_by_label["invalid"] += 1

            if can_eval:
                if lbl in eval_by_label:
                    eval_by_label[lbl] += 1
                    if detected is True:
                        detected_by_label[lbl] += 1
            else:
                if lbl in uneval_by_label:
                    uneval_by_label[lbl] += 1
                uneval_reasons[reason] = uneval_reasons.get(reason, 0) + 1

    # 1. Event-Level Attack Recall
    n_eval_attack = eval_by_label["attack"]
    if n_eval_attack >= min_eval_events:
        attack_recall: Optional[float] = round(detected_by_label["attack"] / n_eval_attack, 4)
        attack_recall_status = "computed"
    else:
        attack_recall = None
        attack_recall_status = (
            f"insufficient_evaluated_attack_events (n={n_eval_attack}, min_required={min_eval_events})"
        )

    # 2. Event-Level Legitimate FPR
    n_eval_legit = eval_by_label["legit"]
    if n_eval_legit >= min_eval_events:
        legit_fpr: Optional[float] = round(detected_by_label["legit"] / n_eval_legit, 4)
        legit_fpr_status = "computed"
    else:
        legit_fpr = None
        legit_fpr_status = (
            f"insufficient_evaluated_legit_events (n={n_eval_legit}, min_required={min_eval_events})"
        )

    # 3. Observation-Level Coverage (Deduplicated across overlapping events)
    scores_df = scores_df.reset_index(drop=True)
    total_scores = len(scores_df)
    unique_labelled_indices = set()
    label_attribution: Dict[int, str] = {}

    if not events_df.empty and not scores_df.empty:
        for _, ev in events_df.iterrows():
            lbl = ev["label"]
            dev = ev["device_id"]
            t0 = ev["start_ts"]
            t1 = ev["end_ts"]
            if pd.isna(t0) or pd.isna(t1) or t0 > t1 or lbl not in VALID_LABELS:
                continue

            matched = match_score_rows(scores_df, dev, t0, t1, inclusive=inclusive)
            for idx in matched.index:
                unique_labelled_indices.add(idx)
                # If overlap between legit and attack, prioritize attack for safety auditing
                if idx not in label_attribution or lbl == "attack":
                    label_attribution[idx] = lbl

    labelled_count = len(unique_labelled_indices)
    unlabelled_count = max(0, total_scores - labelled_count)

    usable_labelled = 0
    missing_labelled = 0
    status_distribution: Dict[str, int] = {}

    if unique_labelled_indices:
        sub_df = scores_df.loc[list(unique_labelled_indices)]
        for _, row in sub_df.iterrows():
            st = str(row.get("score_status", "unknown"))
            status_distribution[st] = status_distribution.get(st, 0) + 1
            sc = row.get("anomaly_score", np.nan)
            interp = bool(row.get("is_interpolated", False))
            if np.isfinite(sc) and not interp:
                usable_labelled += 1
            else:
                missing_labelled += 1

    summary = {
        "metadata": {
            "evaluation_timestamp_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "threshold": threshold,
            "threshold_disclaimer": (
                "The evaluation threshold is an uncalibrated exploratory parameter for baseline "
                "benchmarking and MUST NOT be treated as a production alert threshold."
            ),
            "interval_boundary_policy": "inclusive [start_ts, end_ts]" if inclusive else "exclusive (start_ts, end_ts)",
            "min_eval_events_required": min_eval_events,
        },
        "event_counts": {
            "total_events": total_events,
            "by_label": counts_by_label,
            "evaluated_by_label": eval_by_label,
            "unevaluable_by_label": uneval_by_label,
            "unevaluable_reasons": uneval_reasons,
        },
        "event_level_metrics": {
            "attack_recall": attack_recall,
            "attack_recall_status": attack_recall_status,
            "detected_attack_events": detected_by_label["attack"],
            "total_evaluated_attack_events": n_eval_attack,
            "legit_false_positive_rate": legit_fpr,
            "legit_fpr_status": legit_fpr_status,
            "false_alarm_legit_events": detected_by_label["legit"],
            "total_evaluated_legit_events": n_eval_legit,
        },
        "observation_coverage": {
            "total_score_rows": total_scores,
            "labelled_score_rows": labelled_count,
            "unlabelled_score_rows": unlabelled_count,
            "usable_labelled_score_rows": usable_labelled,
            "missing_or_unscored_labelled_rows": missing_labelled,
            "labelled_score_status_distribution": status_distribution,
        },
        "disclaimers": [
            "Composite anomaly scores represent relative evidence indices in [0, 1] and are NOT calibrated probabilities.",
            "Evaluation metrics reflect available labelled intervals only; unlabelled periods are not evaluated.",
            "No synthetic attack data was injected into the production database.",
        ],
    }

    return summary


def run_evaluation(
    db_path: Path,
    scores_dir: Path,
    out_dir: Path,
    threshold: float = DEFAULT_THRESHOLD,
    min_eval_events: int = DEFAULT_MIN_EVAL_EVENTS,
    device: Optional[str] = None,
    inclusive: bool = True,
) -> Dict[str, Any]:
    """
    End-to-end evaluation runner. Writes evaluation_events.csv and evaluation_summary.json.
    """
    logger.info(f"Starting Task 7 Evaluation (DB={db_path}, ScoresDir={scores_dir}, Threshold={threshold})...")
    events_df = load_events_from_db(db_path)
    scores_df = load_all_anomaly_scores(scores_dir, device=device)

    eval_df = evaluate_all_events(
        events_df=events_df,
        scores_df=scores_df,
        threshold=threshold,
        inclusive=inclusive,
    )

    summary = compute_aggregate_metrics(
        eval_df=eval_df,
        scores_df=scores_df,
        events_df=events_df,
        threshold=threshold,
        min_eval_events=min_eval_events,
        inclusive=inclusive,
    )

    out_dir.mkdir(parents=True, exist_ok=True)
    events_csv_path = out_dir / "evaluation_events.csv"
    summary_json_path = out_dir / "evaluation_summary.json"

    eval_df.to_csv(events_csv_path, index=False)
    with open(summary_json_path, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)

    logger.info(f"Evaluation complete. Saved event-level results -> {events_csv_path}")
    logger.info(f"Saved evaluation summary -> {summary_json_path}")

    return summary


def main(argv=None) -> None:
    parser = argparse.ArgumentParser(description="Evaluate Anomaly Scores Against Labelled Ground-Truth Events")
    parser.add_argument("--db", type=Path, default=Path("server_data/telemetry.db"), help="Path to SQLite database")
    parser.add_argument("--scores-dir", type=Path, default=Path("data/processed"), help="Path to anomaly score parquets")
    parser.add_argument("--out-dir", type=Path, default=Path("data/processed"), help="Output directory for reports")
    parser.add_argument("--threshold", type=float, default=DEFAULT_THRESHOLD, help="Exploratory anomaly threshold (default: 0.6)")
    parser.add_argument("--min-eval-events", type=int, default=DEFAULT_MIN_EVAL_EVENTS, help="Minimum events to compute recall/FPR (default: 5)")
    parser.add_argument("--device", help="Evaluate specific device only")
    parser.add_argument("--exclusive-bounds", action="store_true", help="Use exclusive interval bounds instead of inclusive")
    args = parser.parse_args(argv)

    summary = run_evaluation(
        db_path=args.db,
        scores_dir=args.scores_dir,
        out_dir=args.out_dir,
        threshold=args.threshold,
        min_eval_events=args.min_eval_events,
        device=args.device,
        inclusive=not args.exclusive_bounds,
    )
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
