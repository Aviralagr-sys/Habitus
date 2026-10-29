"""
acceptance/test_scorecard_c_detection.py — Scorecard Section C tests.
Items:
- C-beacon: Burst beacon detection (60s, 120s, 300s) on fine-grained series within +-10%, score >= 0.6; white noise/daily cycle <= 0.3.
- C-shift: Sustained +40 CPU-points for 30 min flagged >= 80% of duration; return to baseline -> no flag within 10 min after end.
- C-spike: Single 5-min benign spike matching seeded download pattern -> score below alert threshold in >= 90% of 20 seeds.
- C-sigma: Sigma used for scoring during 30-min attack rises <= 25% vs pre-attack sigma.
- C-fp: 3 days of attack-free synthetic data -> alerts per day <= 3 per device at chosen threshold.
"""

from __future__ import annotations

import numpy as np
import pandas as pd
import pytest


def test_c_beacon_detection():
    """
    C-beacon:
    1. Inject network-sent bursts every 60s, 120s, 300s for 2h on raw cadence series:
       Must detect period within +-10% and periodicity score >= 0.6.
    2. White noise and pure daily cycle: periodicity score <= 0.3 (n=20 seeds, >= 95% comply).
    """
    from analysis.periodicity import detect_beacon_periodicity

    cadence_s = 15.0
    two_hours_points = int(2 * 3600 / cadence_s)  # 480 points

    # Test beacons at 60s, 120s, 300s
    target_periods_s = [60.0, 120.0, 300.0]
    for target_p in target_periods_s:
        # Create series with bursts every target_p seconds
        pts = np.zeros(two_hours_points, dtype=float)
        burst_step = int(target_p / cadence_s)
        pts[::burst_step] = 50000.0  # burst
        # Add background low noise
        rng = np.random.RandomState(42)
        pts += rng.normal(0, 100.0, two_hours_points)
        pts = np.clip(pts, 0.0, None)

        score, detected_period_s = detect_beacon_periodicity(pts, cadence_s=cadence_s)
        assert score >= 0.6, f"C-beacon: Periodicity score for {target_p}s beacon was {score} (< 0.6)"
        err_pct = abs(detected_period_s - target_p) / target_p
        assert err_pct <= 0.10, f"C-beacon: Detected period {detected_period_s}s outside +-10% of {target_p}s"

    # Test white noise (20 seeds)
    noise_complies = 0
    for seed in range(20):
        rng = np.random.RandomState(seed + 100)
        noise = rng.normal(100.0, 10.0, two_hours_points)
        sc, _ = detect_beacon_periodicity(noise, cadence_s=cadence_s)
        if sc <= 0.3:
            noise_complies += 1
    assert (noise_complies / 20.0) >= 0.95, f"C-beacon: White noise false positive rate too high ({noise_complies}/20 complied <= 0.3)"

    # Test smooth daily cycle (20 seeds with slight noise)
    daily_complies = 0
    for seed in range(20):
        rng = np.random.RandomState(seed + 200)
        t = np.arange(two_hours_points) * cadence_s
        cycle = 1000.0 + 500.0 * np.sin(2 * np.pi * t / 86400.0) + rng.normal(0, 2.0, two_hours_points)
        sc, _ = detect_beacon_periodicity(cycle, cadence_s=cadence_s)
        if sc <= 0.3:
            daily_complies += 1
    assert (daily_complies / 20.0) >= 0.95, f"C-beacon: Daily cycle false positive rate too high ({daily_complies}/20 complied <= 0.3)"


def test_c_shift_sustained_level_shift():
    """
    C-shift: Sustained +40 CPU-points for 30 min -> flagged >= 80% of duration;
    return to baseline -> no flag within 10 min after end.
    """
    from analysis.score import detect_level_shift

    cadence_min = 5.0
    # 24 hours of normal data (288 bins) + 30 min shift (6 bins) + 2 hours recovery (24 bins)
    n = 288 + 6 + 24
    rng = np.random.RandomState(42)
    cpu_baseline = 15.0 + rng.normal(0, 1.5, n)

    # Shift from bin 288 to 294 (30 minutes)
    shift_start = 288
    shift_end = 288 + 6
    cpu_shifted = cpu_baseline.copy()
    cpu_shifted[shift_start:shift_end] += 40.0

    flags, scores = detect_level_shift(cpu_shifted, window_bins=288)

    # During attack (6 bins), flagged at least 80% (i.e. at least 5 of 6 bins)
    attack_flags = flags[shift_start:shift_end]
    flagged_pct = np.mean(attack_flags)
    assert flagged_pct >= 0.80, f"C-shift: Flagged {flagged_pct*100:.1f}% during attack (< 80%)"

    # Within 10 min after end (2 bins after shift_end, i.e. shift_end + 2 to end)
    post_attack_flags = flags[shift_end + 2: shift_end + 10]
    assert np.sum(post_attack_flags) == 0, "C-shift: Alert lingered after recovery!"


def test_c_spike_benign_pattern():
    """
    C-spike: Single 5-min benign spike matching a seeded 'legit download' pattern
    (high net-in, normal CPU) -> score below alert threshold in >= 90% of 20 seeds.
    """
    from analysis.score import evaluate_benign_spike

    complied = 0
    for seed in range(20):
        # 5-min download spike
        score = evaluate_benign_spike(seed=seed, threshold=0.6)
        if score < 0.6:
            complied += 1

    assert (complied / 20.0) >= 0.90, f"C-spike: Benign downloads flagged as anomaly in {20 - complied}/20 seeds"


def test_c_sigma_attack_contamination_resilience():
    """
    C-sigma: Sigma used for scoring during a 30-min attack rises <= 25% vs pre-attack sigma.
    Requires robust statistics (e.g. median/MAD).
    """
    from analysis.baseline_sarima import compute_robust_sigma

    rng = np.random.RandomState(42)
    # Pre-attack clean residuals for 288 bins
    clean_resids = rng.normal(0.0, 2.0, 288)
    pre_attack_sigma = compute_robust_sigma(clean_resids)

    # 30-min attack introduces massive residuals (+40.0) for 6 bins
    contaminated_resids = np.concatenate([clean_resids, [40.0] * 6])
    during_attack_sigma = compute_robust_sigma(contaminated_resids)

    rise_pct = (during_attack_sigma - pre_attack_sigma) / pre_attack_sigma
    assert rise_pct <= 0.25, f"C-sigma: Sigma rose by {rise_pct*100:.1f}% (> 25% limit). Vulnerable to contamination."


def test_c_fp_rate_on_attack_free_data():
    """
    C-fp: On 3 days of attack-free synthetic data, alerts per day <= 3 per device at chosen threshold.
    """
    from acceptance.conftest import generate_synthetic_series
    from analysis.score import compute_daily_alert_count

    df_synth = generate_synthetic_series(n_days=3.0, cadence_s=15.0, seed=42)
    alerts_per_day = compute_daily_alert_count(df_synth, threshold=0.6)
    assert alerts_per_day <= 3.0, f"C-fp: Alerts per day {alerts_per_day} exceeds limit of 3.0"
