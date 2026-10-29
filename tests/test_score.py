import numpy as np
import pandas as pd
import pytest
from pathlib import Path

from analysis.score import (
    WeightedAnomalyScorer,
    LogisticRegressionScorer,
    load_and_align_features,
    score_device_features,
    process_all_devices,
    DEFAULT_W_Z,
    DEFAULT_W_P,
)


def test_score_calculation_and_weights():
    # z = 3.0 -> z_comp = 1.0; fft_peak = 0.5 -> score = 0.6 * 1.0 + 0.4 * 0.5 = 0.8
    scorer = WeightedAnomalyScorer(w_z=0.6, w_p=0.4)
    df = pd.DataFrame({
        "z_score": [3.0, 1.5, -6.0],
        "fft_peak_strength": [0.5, 0.2, 1.0],
        "is_interpolated": [False, False, False],
        "forecast_method": ["sarima"] * 3,
        "periodicity_status": ["success"] * 3,
    })

    scored = scorer.score_features(df)

    # Row 0: 0.6*(3/3) + 0.4*0.5 = 0.6 + 0.2 = 0.8
    assert np.isclose(scored.loc[0, "anomaly_score"], 0.8)
    assert scored.loc[0, "score_status"] == "scored"

    # Row 1: 0.6*(1.5/3) + 0.4*0.2 = 0.3 + 0.08 = 0.38
    assert np.isclose(scored.loc[1, "anomaly_score"], 0.38)

    # Row 2: |-6| capped at 1.0 -> 0.6*1.0 + 0.4*1.0 = 1.0
    assert np.isclose(scored.loc[2, "anomaly_score"], 1.0)


def test_weight_validation():
    # Weights must sum to 1.0
    with pytest.raises(ValueError, match="must sum to 1.0"):
        WeightedAnomalyScorer(w_z=0.7, w_p=0.5)

    # Weights cannot be negative
    with pytest.raises(ValueError, match="must be non-negative"):
        WeightedAnomalyScorer(w_z=-0.2, w_p=1.2)

    # Weights cannot be infinite or NaN
    with pytest.raises(ValueError, match="must be finite"):
        WeightedAnomalyScorer(w_z=np.nan, w_p=0.4)


def test_interpolated_rows_excluded():
    scorer = WeightedAnomalyScorer()
    df = pd.DataFrame({
        "z_score": [2.0],
        "fft_peak_strength": [0.8],
        "is_interpolated": [True],
        "forecast_method": ["sarima"],
        "periodicity_status": ["success"],
    })

    scored = scorer.score_features(df)
    assert scored.loc[0, "score_status"] == "interpolated_observation"
    assert np.isnan(scored.loc[0, "anomaly_score"]), "Interpolated observations must not yield genuine anomaly scores"


def test_partial_evidence_policy():
    # Strict policy (default): missing periodicity -> NaN score
    strict_scorer = WeightedAnomalyScorer(allow_partial=False)
    df = pd.DataFrame({
        "z_score": [2.5, np.nan],
        "fft_peak_strength": [np.nan, 0.7],
        "is_interpolated": [False, False],
        "forecast_method": ["sarima", "insufficient_history"],
        "periodicity_status": ["insufficient_history", "success"],
    })

    scored_strict = strict_scorer.score_features(df)
    assert np.isnan(scored_strict.loc[0, "anomaly_score"])
    assert scored_strict.loc[0, "score_status"] == "missing_periodicity"
    assert np.isnan(scored_strict.loc[1, "anomaly_score"])
    assert scored_strict.loc[1, "score_status"] == "missing_z_score"

    # Partial policy: allow single feature scoring
    partial_scorer = WeightedAnomalyScorer(allow_partial=True)
    scored_partial = partial_scorer.score_features(df)
    assert not np.isnan(scored_partial.loc[0, "anomaly_score"])
    assert scored_partial.loc[0, "score_status"] == "partial_evidence_z_only"
    assert not np.isnan(scored_partial.loc[1, "anomaly_score"])
    assert scored_partial.loc[1, "score_status"] == "partial_evidence_period_only"


def test_join_correctness_and_duplicate_prevention(tmp_path):
    times = pd.date_range("2026-10-15 00:00:00", periods=5, freq="5min", tz="UTC")

    # Valid forecast dataframe
    df_fc = pd.DataFrame({
        "device_id": ["dev-1"] * 5,
        "ts": times,
        "metric": ["cpu.percent_total"] * 5,
        "z_score": [1.0, 2.0, 0.5, 3.0, 1.2],
        "method": ["sarima"] * 5,
        "is_interpolated": [False] * 5,
    })

    # Periodicity dataframe with duplicate timestamp key (defect simulation)
    df_pd_dup = pd.DataFrame({
        "device_id": ["dev-1"] * 5,
        "ts": [times[0], times[0], times[2], times[3], times[4]],  # duplicate times[0]
        "metric": ["cpu.percent_total"] * 5,
        "fft_peak_strength": [0.4] * 5,
        "acf_peak_strength": [0.3] * 5,
        "method": ["fft_acf_rolling"] * 5,
        "status": ["success"] * 5,
        "is_interpolated": [False] * 5,
    })

    fc_file = tmp_path / "dev-1_baseline_forecasts.parquet"
    pd_dup_file = tmp_path / "dev-1_periodicity.parquet"
    df_fc.to_parquet(fc_file, index=False)
    df_pd_dup.to_parquet(pd_dup_file, index=False)

    # Joining with duplicate keys must raise ValueError to prevent row inflation
    with pytest.raises(ValueError, match="Duplicate join keys detected"):
        load_and_align_features(fc_file, pd_dup_file)


def test_score_pipeline_output_schema_and_determinism(tmp_path):
    times = pd.date_range("2026-10-15 00:00:00", periods=10, freq="5min", tz="UTC")
    df_fc = pd.DataFrame({
        "device_id": ["laptop-test"] * 10,
        "ts": times,
        "metric": ["cpu.percent_total"] * 10,
        "z_score": np.random.normal(0, 1, 10),
        "method": ["sarima"] * 10,
        "is_interpolated": [False] * 10,
    })
    df_pd = pd.DataFrame({
        "device_id": ["laptop-test"] * 10,
        "ts": times,
        "metric": ["cpu.percent_total"] * 10,
        "fft_peak_strength": np.random.uniform(0.1, 0.8, 10),
        "acf_peak_strength": np.random.uniform(0.1, 0.8, 10),
        "method": ["fft_acf_rolling"] * 10,
        "status": ["success"] * 10,
        "is_interpolated": [False] * 10,
    })

    fc_file = tmp_path / "laptop-test_baseline_forecasts.parquet"
    pd_file = tmp_path / "laptop-test_periodicity.parquet"
    out_dir = tmp_path / "scores_out"
    df_fc.to_parquet(fc_file, index=False)
    df_pd.to_parquet(pd_file, index=False)

    scored_1 = score_device_features(fc_file, pd_file, out_dir=out_dir)

    expected_cols = [
        "device_id", "ts", "metric", "z_score", "z_component",
        "fft_peak_strength", "acf_peak_strength", "w_z", "w_p",
        "anomaly_score", "score_status", "forecast_method",
        "periodicity_method", "is_interpolated"
    ]
    for col in expected_cols:
        assert col in scored_1.columns, f"Missing output column {col}"

    # Repeated runs on identical input must be deterministic
    scored_2 = score_device_features(fc_file, pd_file, out_dir=out_dir)
    pd.testing.assert_frame_equal(scored_1, scored_2)


def test_insufficient_history_and_model_failure_statuses():
    scorer = WeightedAnomalyScorer()
    df = pd.DataFrame({
        "z_score": [np.nan, np.nan, np.nan],
        "fft_peak_strength": [np.nan, np.nan, np.nan],
        "is_interpolated": [False, False, False],
        "forecast_method": ["insufficient_history", "model_failed", "sarima"],
        "periodicity_status": ["missing_gap", "model_failed", "missing_gap"],
    })

    scored = scorer.score_features(df)
    # Row 0: fc insufficient_history
    assert scored.loc[0, "score_status"] == "insufficient_history"
    assert np.isnan(scored.loc[0, "anomaly_score"])

    # Row 1: model_failed
    assert scored.loc[1, "score_status"] == "missing_evidence"
    assert np.isnan(scored.loc[1, "anomaly_score"])

    # Row 2: periodicity missing_gap
    assert scored.loc[2, "score_status"] == "missing_gap"
    assert np.isnan(scored.loc[2, "anomaly_score"])


def test_timestamp_mismatch_and_alignment(tmp_path):
    times_fc = pd.date_range("2026-10-15 00:00:00", periods=3, freq="5min", tz="UTC")
    # Shifted times for periodicity
    times_pd = pd.date_range("2026-10-15 00:05:00", periods=3, freq="5min", tz="UTC")

    df_fc = pd.DataFrame({
        "device_id": ["dev-x"] * 3,
        "ts": times_fc,
        "metric": ["cpu.percent_total"] * 3,
        "z_score": [1.0, 2.0, 3.0],
        "method": ["sarima"] * 3,
        "is_interpolated": [False] * 3,
    })
    df_pd = pd.DataFrame({
        "device_id": ["dev-x"] * 3,
        "ts": times_pd,
        "metric": ["cpu.percent_total"] * 3,
        "fft_peak_strength": [0.5, 0.6, 0.7],
        "acf_peak_strength": [0.4, 0.5, 0.6],
        "method": ["fft_acf_rolling"] * 3,
        "status": ["success"] * 3,
        "is_interpolated": [False] * 3,
    })

    fc_file = tmp_path / "dev-x_baseline_forecasts.parquet"
    pd_file = tmp_path / "dev-x_periodicity.parquet"
    df_fc.to_parquet(fc_file, index=False)
    df_pd.to_parquet(pd_file, index=False)

    aligned = load_and_align_features(fc_file, pd_file)
    # Only overlapping timestamps should match (00:05 and 00:10 -> 2 rows)
    assert len(aligned) == 2
    assert aligned["ts"].tolist() == [times_fc[1], times_fc[2]]


def test_logistic_regression_scorer_interface():
    # 1. Unfitted scorer raises RuntimeError
    scorer = LogisticRegressionScorer()
    df = pd.DataFrame({
        "z_score": [1.0, 2.0],
        "fft_peak_strength": [0.3, 0.8],
        "acf_peak_strength": [0.2, 0.6],
        "is_interpolated": [False, False],
    })
    with pytest.raises(RuntimeError, match="has not been trained"):
        scorer.score_features(df)

    # 2. Fit and score
    X_train = np.array([
        [0.1, 0.1, 0.1],
        [0.2, 0.2, 0.1],
        [0.9, 0.8, 0.7],
        [1.0, 0.9, 0.8],
    ])
    y_train = np.array([0, 0, 1, 1])
    scorer.fit(X_train, y_train)

    scored = scorer.score_features(df)
    assert "anomaly_score" in scored.columns
    assert "score_status" in scored.columns
    assert scored.loc[0, "score_status"] == "scored_logistic"
    assert 0.0 <= scored.loc[0, "anomaly_score"] <= 1.0


def test_no_probability_claims_in_docstrings():
    import analysis.score as score_module
    doc = score_module.__doc__ or ""
    # Docstring must explicitly state it does NOT claim scores are probabilities
    assert "Does NOT claim scores are probabilities" in doc or "not claim" in doc.lower()

