"""Independent resource-spike detection (src/telemetry/spikes.py): robust baselines, sustain, cold start, stale data,
benign patterns, detection latency and false positives on synthetic laptop days. Synthetic data only."""
from datetime import datetime, timedelta, timezone
import math
import random
import time

import pytest

from telemetry import spikes
from telemetry.spikes import BY_KEY, MB, build_series, cleared, compose, detect

T0 = datetime(2026, 10, 28, 6, 0, 0, tzinfo=timezone.utc)
CPU, MEM, WRITE, SENT = BY_KEY["cpu.percent_total"], BY_KEY["mem.percent"], BY_KEY["diskio.write_bytes_delta"], BY_KEY["net.bytes_sent_delta"]
PROC, CONN = BY_KEY["proc.total"], BY_KEY["conn.total"]


def at(i):
    return T0 + timedelta(seconds=15 * i)


def rows(values, start=0):
    return [{"ts": at(start + i).isoformat(), "interval_s": 15, "value": v} for i, v in enumerate(values)]


def ser(rule, values, start=0):
    now = at(start + len(values) - 1).timestamp()
    return build_series(rule, rows(values, start), now), now


def noisy(rng, centre, spread, n):
    return [max(0.0, rng.gauss(centre, spread)) for _ in range(n)]


# ---- the detector alone raises the alert -------------------------------------------------------------

def test_sudden_cpu_jump_alerts_without_any_other_signal():
    rng = random.Random(1)
    s, now = ser(CPU, noisy(rng, 10, 3, 400) + [78, 80, 79, 81])
    d = detect(CPU, s, now)
    assert d and d["level"] == "warn" and d["kind"] == "sudden" and not d["cold"]
    assert d["median"] == pytest.approx(10, abs=1.5) and d["ratio"] > 6 and d["value"] == 81


def test_cpu_80_percent_is_a_spike_even_though_the_advisor_would_stay_silent():
    from telemetry import advisor
    rule = next(r for r in advisor.RULES if r.key == "cpu.percent_total")
    rng = random.Random(2)
    vals = noisy(rng, 10, 3, 400) + [80] * 4
    s, now = ser(CPU, vals)
    samples = [{"ts": at(i).isoformat(), "metrics": {"cpu.percent_total": v}} for i, v in enumerate(vals)]
    assert advisor.evaluate(rule, samples) is None      # under 85 % and not for 3 minutes
    assert detect(CPU, s, now) is not None              # but far from normal


def test_one_sample_cpu_peak_is_not_a_spike():
    rng = random.Random(3)
    s, now = ser(CPU, noisy(rng, 10, 3, 400) + [97])
    assert detect(CPU, s, now) is None


def test_two_samples_is_still_short_of_sustain():
    rng = random.Random(3)
    s, now = ser(CPU, noisy(rng, 10, 3, 400) + [90, 92])
    assert detect(CPU, s, now) is None


def test_noisy_busy_baseline_does_not_alert_on_ordinary_peaks():
    rng = random.Random(4)
    base = noisy(rng, 35, 15, 500)                   # a developer laptop: compiles, browsers
    s, now = ser(CPU, base + [85, 80, 88])
    assert detect(CPU, s, now) is None               # normal for this device, so not a spike


def test_compile_bursts_do_not_alert():
    rng = random.Random(5)
    vals = noisy(rng, 12, 3, 300)
    for _ in range(10):                              # alternating burst / quiet, never 3 high samples in a row
        vals += [92, 95, 15, 90, 20, 94, 12]
    s, now = ser(CPU, vals)
    assert detect(CPU, s, now) is None


def test_steady_unexplained_load_alerts():
    rng = random.Random(6)
    s, now = ser(CPU, noisy(rng, 8, 2, 300) + [72] * 20)   # e.g. a miner: steady, far above this device's normal
    d = detect(CPU, s, now)
    assert d and d["kind"] == "sudden" and d["samples"] >= 3


def test_memory_leak_is_a_ramp():
    rng = random.Random(7)
    ramp = [50 + i * 0.9 for i in range(45)]                # 50 -> 90 over ~11 min
    s, now = ser(MEM, noisy(rng, 52, 1, 400) + ramp)
    d = detect(MEM, s, now)
    assert d and d["kind"] == "ramp" and d["value"] > 80


# ---- rates, strong single-sample bursts and criticality ----------------------------------------------

def test_single_huge_disk_write_burst_alerts_on_one_sample():
    rng = random.Random(8)
    quiet = [abs(rng.gauss(4 * MB, 2 * MB)) for _ in range(300)]      # per 15 s interval
    s, now = ser(WRITE, quiet + [7e9])                               # 7 GB in one interval ~ 467 MB/s
    d = detect(WRITE, s, now)
    assert d and d["kind"] == "short" and d["level"] in ("warn", "crit")


def test_sustained_disk_writes_levels():
    rng = random.Random(9)
    quiet = [abs(rng.gauss(4 * MB, 2 * MB)) for _ in range(300)]
    mid = detect(WRITE, *ser(WRITE, quiet + [100 * MB * 15] * 4))
    hot = detect(WRITE, *ser(WRITE, quiet + [300 * MB * 15] * 4))
    assert mid and mid["level"] == "warn" and hot and hot["level"] == "crit"


def test_deltas_are_judged_as_rates_using_the_sample_interval():
    # same bytes over a 60 s interval is a quarter of the rate: no spike
    quiet = [4 * MB] * 300
    rs = rows(quiet + [40 * MB * 15] * 4)
    for r in rs[-4:]:
        r["interval_s"] = 60
    now = at(303).timestamp()
    assert detect(WRITE, build_series(WRITE, rs, now), now) is None


def test_exfiltration_sized_upload_alerts():
    rng = random.Random(10)
    quiet = [abs(rng.gauss(0.2 * MB, 0.1 * MB)) * 15 for _ in range(300)]
    s, now = ser(SENT, quiet + [9 * MB * 15] * 5)
    d = detect(SENT, s, now)
    assert d and d["ratio"] > 20


def test_process_and_connection_bursts():
    rng = random.Random(11)
    p, n = ser(PROC, noisy(rng, 260, 4, 300) + [380, 390, 400])
    assert detect(PROC, p, n)
    c, n2 = ser(CONN, noisy(rng, 90, 10, 300) + [900, 950])
    assert detect(CONN, c, n2)
    q, n3 = ser(PROC, noisy(rng, 260, 4, 300) + [270, 268, 275])
    assert detect(PROC, q, n3) is None


# ---- cold start --------------------------------------------------------------------------------------

def test_cold_start_alerts_only_on_the_absolute_critical_level():
    rng = random.Random(12)
    young = noisy(rng, 10, 3, 20)
    d = detect(CPU, *ser(CPU, young + [98, 99, 98]))
    assert d and d["cold"] and d["level"] == "crit" and d["median"] == 0
    assert detect(CPU, *ser(CPU, young + [80, 82, 81])) is None      # unusual, but there is no baseline to say so
    assert detect(SENT, *ser(SENT, young[:20] + [9 * MB * 15] * 5)) is None   # no crit level defined for a cold upload


def test_cold_alert_says_it_is_still_learning():
    ev = detect(CPU, *ser(CPU, [10.0] * 20 + [99, 99, 99]))
    text = " ".join(compose(CPU, "crit", ev)["why"])
    assert "not watched this device long enough" in text


# ---- bad, missing and late data fail closed ----------------------------------------------------------

def test_stale_data_is_neither_alert_nor_all_clear():
    s, now = ser(CPU, [10.0] * 400 + [90] * 4)
    late = now + 300
    assert detect(CPU, s, late) is None
    assert not cleared(CPU, s, late, median=10, threshold=60)


def test_duplicates_disorder_and_garbage_are_cleaned():
    good = rows([10.0] * 100)
    junk = [{"ts": "nonsense", "value": 5}, {"ts": at(3).isoformat(), "value": None}, {"ts": at(4).isoformat(), "value": float("nan")},
            {"ts": at(5).isoformat(), "value": float("inf")}, {"ts": at(6).isoformat(), "value": True},
            {"ts": at(500).isoformat(), "value": 99}]       # dated in the future
    dup = [dict(good[10], value=77.0)]                       # same timestamp again
    now = at(99).timestamp()
    out = build_series(CPU, list(reversed(good)) + junk + dup, now)
    assert len(out) == 100 and [t for t, _ in out] == sorted(t for t, _ in out)
    assert dict(out)[at(10).timestamp()] == 77.0 and dict(out)[at(5).timestamp()] == 10.0


def test_gap_breaks_the_run_so_old_and_new_samples_do_not_add_up():
    base = rows([10.0] * 300)
    hot = rows([90.0] * 4, start=320)           # 20 samples of silence first, spike samples never contiguous with nothing
    hot = [dict(r) for r in hot]
    hot[1]["ts"] = at(320 + 40).isoformat()      # and a 10-minute hole inside the spike itself
    hot[2]["ts"] = at(320 + 80).isoformat()
    hot[3]["ts"] = at(320 + 81).isoformat()
    now = at(320 + 81).timestamp()
    assert detect(CPU, build_series(CPU, base + hot, now), now) is None


def test_spike_between_two_looks_is_still_caught_once():
    rng = random.Random(13)
    vals = noisy(rng, 10, 3, 400) + [85, 86, 87] + [10, 11]    # the monitor looks two samples late
    s, now = ser(CPU, vals)
    assert detect(CPU, s, now) is not None


# ---- never learn from suspicious periods -------------------------------------------------------------

def test_a_long_plateau_does_not_become_normal_when_excluded():
    rng = random.Random(14)
    quiet = noisy(rng, 10, 3, 200)
    plateau = noisy(rng, 78, 2, 900)                    # miner-like: hours of it
    vals = quiet + plateau
    s, now = ser(CPU, vals)
    # with no memory of earlier spikes the plateau has become the median, so nothing looks unusual any more
    assert detect(CPU, s, now) is None
    # the monitor remembers the interval it already alerted on and keeps it out of the baseline
    ex = [(at(200).timestamp(), at(1099).timestamp())]
    d = detect(CPU, s, now, exclude=ex)
    assert d and not d["cold"] and d["median"] < 15      # still unusual: the plateau was never learned as normal
    long_quiet = noisy(rng, 10, 3, 800)
    s2, now2 = ser(CPU, long_quiet + plateau)
    ex2 = [(at(800).timestamp(), at(1699).timestamp())]
    d2 = detect(CPU, s2, now2, exclude=ex2)
    assert d2 and d2["median"] < 15


def test_short_earlier_burst_does_not_inflate_the_baseline():
    rng = random.Random(15)
    vals = noisy(rng, 10, 3, 300) + [90] * 5 + noisy(rng, 10, 3, 100) + [80, 81, 82]
    d = detect(CPU, *ser(CPU, vals))
    assert d and d["median"] < 14


# ---- clearing ----------------------------------------------------------------------------------------

def test_clearing_needs_consecutive_calm_samples_with_hysteresis():
    med, thr = 10.0, 65.0                        # clear level = 10 + 0.6*55 = 43
    assert cleared(CPU, *ser(CPU, [10.0] * 50 + [20, 21, 19, 22]), median=med, threshold=thr)
    assert not cleared(CPU, *ser(CPU, [10.0] * 50 + [20, 21, 19, 50]), median=med, threshold=thr)
    s, now = ser(CPU, [10.0] * 50)
    assert not cleared(CPU, s[-3:], now, med, thr)                # fewer than CLEAR_N samples


# ---- the numbers a reviewer cares about --------------------------------------------------------------

def test_detection_latency_is_the_sustain_window():
    rng = random.Random(16)
    quiet = noisy(rng, 10, 3, 400)
    onset = len(quiet)
    seen_at = None
    for k in range(1, 8):
        vals = quiet + [80] * k
        s, now = ser(CPU, vals)
        if detect(CPU, s, now):
            seen_at = k
            break
    assert seen_at == CPU.sustain                       # 3 samples ~ 45 s after onset, no sooner and no later


def test_no_false_alerts_on_a_synthetic_idle_day_with_normal_bursts():
    rng = random.Random(17)
    vals = []
    for i in range(5760):                               # 24 h of 15 s samples
        v = rng.gauss(11, 3)
        if rng.random() < 0.01:                         # an app launch: one hot sample
            v = rng.uniform(60, 100)
        vals.append(max(0.0, v))
    series, _ = ser(CPU, vals)
    fired = 0
    for end in range(400, len(series), 20):             # a look every 5 minutes
        sub = series[:end]
        if detect(CPU, sub, sub[-1][0]):
            fired += 1
    assert fired == 0


def test_detector_cost_is_small():
    rng = random.Random(18)
    all_series = {r.key: build_series(r, rows([abs(rng.gauss(20, 3)) * (MB if r.per_second else 1) * (15 if r.per_second else 1)
                                               for _ in range(1440)]), at(1439).timestamp()) for r in spikes.RULES}
    now = at(1439).timestamp()
    t = time.perf_counter()
    for r in spikes.RULES:
        detect(r, all_series[r.key], now)
    assert time.perf_counter() - t < 0.5                # one device, six hours of history, every rule


# ---- wording -----------------------------------------------------------------------------------------

def test_compose_names_the_numbers_and_the_cause():
    ev = detect(CPU, *ser(CPU, [10.0, 11.0, 9.0] * 140 + [80, 81, 82]))
    unknown = compose(CPU, "warn", ev)
    assert "80%" not in unknown["title"] and "82%" in unknown["title"] and "normally" in unknown["title"]
    assert "cannot tell" in unknown["summary"] and any("Task Manager" in s for s in unknown["steps"])
    threat = compose(CPU, "warn", ev, "threat", reasons=["unsigned program in Temp"])
    assert "malware" in threat["summary"] and any("Defender" in s for s in threat["steps"])
    assert any("learned from" in w for w in unknown["why"])


def test_disk_advice_points_at_ransomware_panel():
    ev = detect(WRITE, *ser(WRITE, [4 * MB] * 300 + [7e9]))
    assert any("Ransomware" in s for s in compose(WRITE, "warn", ev)["steps"])


def test_rules_are_well_formed():
    for r in spikes.RULES:
        assert r.sustain >= 1 and r.min_abs > 0 and r.min_rise > 0 and r.z > 0 and r.scale_floor > 0
        assert r.unit in ("%", "B/s", "")
        assert r.group in spikes.GROUP_STEPS
        if math.isfinite(r.strong_abs):
            assert r.strong_abs >= r.min_abs
    assert len({r.key for r in spikes.RULES}) == len(spikes.RULES)
