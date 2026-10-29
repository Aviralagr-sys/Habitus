"""
src/telemetry/spikes.py: resource spikes as security signals in their own right. Pure functions: no I/O, no clock.

The threshold advisor (advisor.py) answers "is this metric above a fixed limit for minutes?". This module answers a
different question: "is this metric far outside what THIS device normally does right now?". A laptop that idles at
10 % CPU and jumps to 80 % is unusual even though 80 % is under the advisor's 85 % limit, and a disk that suddenly
writes 150 MB/s has no fixed limit at all. A spike raises an alert by itself: no browser, no network event and no
second rule is needed. Correlation (incidents.py) can raise confidence later; it never gates the alert.

How a spike is judged (all numbers live in RULES below):
  baseline   median and MAD (median absolute deviation) of the last 6 h of this device's own samples, after dropping
             the samples that were themselves outliers or inside an earlier spike. Median/MAD, not mean/stdev, so
             one earlier burst cannot move the yardstick.
  trigger    the value must clear ALL of: an absolute floor (idle noise never counts), a rise over the median, a ratio
             over the median, and a robust z-score; and it must hold for `sustain` consecutive samples. Only metrics
             with a defined `strong_abs` may alert on a single sample (a one-sample burst of 6 GB of disk writes is
             not noise; a one-sample CPU peak is a program starting).
  cold start fewer than MIN_BASELINE samples means no baseline yet. Then only the absolute `crit_abs` can alert, and
             the alert says the baseline is still being learned.
  honesty    samples arrive every ~15 s, each one an average over that interval. A burst shorter than a sample is
             smoothed away; this module never claims otherwise. Stale, duplicated, out-of-order and gappy data fail
             closed (no alert, and no "all clear" either).

Free text is composed at display time from numbers (compose), in line with the alert store's no-free-text rule.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import math
import statistics
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

NOMINAL_INTERVAL_S = 15.0
MAX_GAP_S = 3 * NOMINAL_INTERVAL_S    # a longer silence breaks "consecutive": sleep, outage, restart
STALE_S = 120                         # newest sample older than this: no news is not an alert, and not an all-clear
BASELINE_S = 6 * 3600                 # how far back "normal" is learned
GUARD = 2                             # samples kept between the baseline and the spike so a ramp can't pollute it
MIN_BASELINE = 40                     # ~10 min of samples; fewer means the baseline is still being learned
LOOKBACK = 3                          # windows tried per look: the monitor looks every ~30 s, samples come every ~15 s
CLEAR_N = 4                           # consecutive samples back under the clear level before a spike is "over"
COOLDOWN_S = 600                      # a spike that returns inside this window re-opens the same record
TRIM_Z = 4.0                          # baseline samples further out than this are treated as earlier spikes
MAD_K = 1.4826                        # MAD -> stdev equivalent for roughly normal data
MB = 1_000_000.0


@dataclass(frozen=True)
class SpikeRule:
    key: str                        # sample metric key
    label: str
    group: str                      # cpu | memory | paging | disk | network | processes | connections
    unit: str                       # "%", "B/s", "" (counts)
    min_abs: float                  # never a spike below this, however unusual
    min_rise: float                 # and it must exceed the baseline median by at least this
    min_ratio: float = 1.0          # and be at least this multiple of the median (ignored when the median is 0)
    z: float = 6.0                  # and be at least this many robust standard deviations above the median
    sustain: int = 3                # consecutive samples that must qualify
    strong_abs: float = math.inf    # one sample at/above this is enough ("short" spike); inf = never alert on one sample
    crit_abs: float = math.inf      # at/above this the spike is critical; also the only trigger during cold start
    scale_floor: float = 1.0        # smallest spread assumed, so a flat baseline doesn't make tiny wiggles "infinite z"
    per_second: bool = False        # the stored value is a per-interval delta; judge it as a per-second rate
    triage_metric: Optional[str] = None   # name the existing triage cascade understands, if it does


RULES: Tuple[SpikeRule, ...] = (
    SpikeRule("cpu.percent_total", "CPU", "cpu", "%", 55, 35, 2.0, sustain=3, crit_abs=95, scale_floor=2.0,
              triage_metric="cpu.percent_total"),
    SpikeRule("mem.percent", "Memory (RAM)", "memory", "%", 80, 15, 1.0, sustain=3, crit_abs=97, scale_floor=1.5,
              triage_metric="memory.percent"),
    SpikeRule("swap.percent", "Swap / page file", "paging", "%", 40, 20, 1.0, sustain=3, crit_abs=90, scale_floor=2.0),
    SpikeRule("swap.sout_delta", "Paging out to disk", "paging", "B/s", 20 * MB, 20 * MB, 10.0, sustain=2,
              crit_abs=200 * MB, scale_floor=1 * MB, per_second=True),
    SpikeRule("diskio.write_bytes_delta", "Disk writes", "disk", "B/s", 30 * MB, 25 * MB, 8.0, sustain=3,
              strong_abs=400 * MB, crit_abs=250 * MB, scale_floor=0.5 * MB, per_second=True,
              triage_metric="disk.write_bytes_rate"),
    SpikeRule("diskio.read_bytes_delta", "Disk reads", "disk", "B/s", 60 * MB, 50 * MB, 8.0, sustain=3,
              strong_abs=800 * MB, crit_abs=500 * MB, scale_floor=1 * MB, per_second=True,
              triage_metric="disk.read_bytes_rate"),
    SpikeRule("net.bytes_sent_delta", "Network upload", "network", "B/s", 4 * MB, 3 * MB, 10.0, sustain=4,
              strong_abs=80 * MB, crit_abs=30 * MB, scale_floor=0.1 * MB, per_second=True),
    SpikeRule("net.bytes_recv_delta", "Network download", "network", "B/s", 25 * MB, 20 * MB, 10.0, sustain=3,
              strong_abs=250 * MB, scale_floor=0.5 * MB, per_second=True),
    SpikeRule("proc.total", "Running programs", "processes", "", 150, 60, 1.3, sustain=2, strong_abs=600,
              crit_abs=800, scale_floor=5.0),
    SpikeRule("conn.total", "Network connections", "connections", "", 300, 200, 3.0, sustain=2, strong_abs=5000,
              crit_abs=8000, scale_floor=10.0),
    SpikeRule("conn.unique_remote_hosts", "Distinct servers contacted", "connections", "", 80, 60, 3.0, sustain=2,
              strong_abs=1000, crit_abs=1500, scale_floor=4.0),
)
BY_KEY = {r.key: r for r in RULES}
METRIC_PREFIX = "spike."   # advisories use "spike.<key>" so the Alerts page and sound/popup notifier pick spikes up too


# ----------------------------------------------------------------------- series

def parse_ts(ts: Any) -> Optional[float]:
    """Epoch seconds from an ISO string, or None. Naive times are taken as UTC."""
    try:
        dt = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
    except ValueError:
        return None
    return (dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)).timestamp()


def build_series(rule: SpikeRule, rows: Iterable[Dict[str, Any]], now: float) -> List[Tuple[float, float]]:
    """
    rows: [{"ts": iso, "interval_s": float|None, "value": number|None}] in any order.
    Returns [(epoch, value)] oldest first: duplicates collapsed (newest write wins), non-finite and missing values
    dropped, samples dated more than 2 minutes in the future dropped (clock skew), deltas turned into per-second rates.
    """
    by_t: Dict[float, float] = {}
    for r in rows:
        t = parse_ts(r.get("ts"))
        v = r.get("value")
        if t is None or t > now + 120 or isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v):
            continue
        if rule.per_second:
            iv = r.get("interval_s")
            iv = float(iv) if isinstance(iv, (int, float)) and 1.0 <= iv <= 600.0 else NOMINAL_INTERVAL_S
            v = v / iv
        by_t[t] = float(v)
    return sorted(by_t.items())


def baseline_stats(values: Sequence[float]) -> Optional[Dict[str, float]]:
    """Median and scaled MAD after one trim pass that drops earlier outliers. None for an empty list."""
    if not values:
        return None
    vals = list(values)
    for _ in range(2):   # second pass: the trim itself moved the median
        med = statistics.median(vals)
        mad = statistics.median(abs(v - med) for v in vals)
        scale = MAD_K * mad
        if scale <= 0:
            break
        kept = [v for v in vals if (v - med) / scale <= TRIM_Z]   # upside only: a spike is an upward outlier
        if len(kept) == len(vals) or len(kept) < max(10, len(vals) // 2):
            break
        vals = kept
    med = statistics.median(vals)
    mad = statistics.median(abs(v - med) for v in vals)
    return {"median": med, "mad": mad, "n": len(vals)}


def _tail(series: Sequence[Tuple[float, float]], limit: int) -> List[Tuple[float, float]]:
    """The newest run of samples with no gap longer than MAX_GAP_S, at most `limit` long, oldest first."""
    out: List[Tuple[float, float]] = []
    for t, v in reversed(series):
        if out and out[-1][0] - t > MAX_GAP_S:
            break
        out.append((t, v))
        if len(out) >= limit:
            break
    return out[::-1]


def threshold_for(rule: SpikeRule, med: float, scale: float) -> float:
    """The smallest value that counts as a spike given this baseline."""
    t = max(rule.min_abs, med + rule.min_rise, med + rule.z * scale)
    if med > 0:
        t = max(t, med * rule.min_ratio)
    return t


def detect(rule: SpikeRule, series: Sequence[Tuple[float, float]], now: float,
           exclude: Sequence[Tuple[float, float]] = ()) -> Optional[Dict[str, Any]]:
    """
    Judge the newest samples of `series` (from build_series). `exclude` is [(start, end)] epoch intervals of earlier
    spikes, kept out of the baseline so a suspicious period never becomes "normal".
    The monitor looks every ~30 s but samples arrive every ~15 s, so the last LOOKBACK windows are tried (a spike
    that ended between two looks is still caught, once).
    Returns None, or {level, kind, value, peak, since, median, scale, n_base, threshold, z, ratio, cold, samples}.
    """
    if not series or now - series[-1][0] > STALE_S:
        return None
    tail = _tail(series, rule.sustain + LOOKBACK + 8)
    for k in range(min(LOOKBACK, len(tail))):
        window = tail[:len(tail) - k]
        found = _judge(rule, series, window, now, exclude)
        if found:
            return found
    return None


def _judge(rule: SpikeRule, series: Sequence[Tuple[float, float]], tail: Sequence[Tuple[float, float]], now: float,
           exclude: Sequence[Tuple[float, float]]) -> Optional[Dict[str, Any]]:
    use = tail[-rule.sustain:]
    cut = use[0][0] - GUARD * NOMINAL_INTERVAL_S
    lo = now - BASELINE_S
    base_vals = [v for t, v in series if lo <= t < cut and not any(a <= t <= b for a, b in exclude)]
    stats = baseline_stats(base_vals)
    cold = stats is None or stats["n"] < MIN_BASELINE
    med = 0.0 if cold or stats is None else stats["median"]
    scale = max(rule.scale_floor, MAD_K * (0.0 if cold or stats is None else stats["mad"]))

    last = tail[-1][1]
    if cold:
        # No baseline yet: only an absolute, unmistakable level may alert.
        if not math.isfinite(rule.crit_abs) or len(use) < rule.sustain or min(v for _, v in use) < rule.crit_abs:
            return None
        thr, sustained, short = rule.crit_abs, True, False
    else:
        thr = threshold_for(rule, med, scale)
        sustained = len(use) >= rule.sustain and all(v >= thr for _, v in use)
        short = (not sustained and math.isfinite(rule.strong_abs) and last >= max(thr, rule.strong_abs))
        if not (sustained or short):
            return None

    # Walk back from the newest qualifying sample through the whole series (not just the tail) to find where the run began.
    upto = [(t, v) for t, v in series if t <= tail[-1][0]]
    since_t, prev_t, before_v = upto[-1][0], upto[-1][0], None
    for t, v in reversed(upto):
        if prev_t - t > MAX_GAP_S or v < thr:
            before_v = v if prev_t - t <= MAX_GAP_S else None
            break
        since_t = prev_t = t
    inside = [v for t, v in upto if t >= since_t]
    peak = max(inside)
    mildest = min(inside) if sustained else last
    # "sudden": the sample just before the run was nowhere near the threshold, i.e. it jumped; otherwise it ramped up.
    sudden = before_v is not None and before_v < med + 0.5 * (thr - med)
    kind = "short" if short and not sustained else ("sudden" if sudden else "ramp")
    z = (last - med) / scale if scale > 0 else 0.0
    return {
        "level": "crit" if mildest >= rule.crit_abs else "warn",
        "kind": kind, "value": last, "peak": peak,
        "since": datetime.fromtimestamp(since_t, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "median": med, "scale": scale, "n_base": 0 if stats is None else int(stats["n"]), "threshold": thr,
        "z": round(z, 1), "ratio": round(last / med, 1) if med > 0 else None, "cold": cold, "samples": len(inside),
    }


def cleared(rule: SpikeRule, series: Sequence[Tuple[float, float]], now: float, median: float, threshold: float) -> bool:
    """
    True when a spike opened against (median, threshold) is over: the newest CLEAR_N contiguous samples are all back
    under the clear level, which sits 60 % of the way from the baseline up to the trigger (hysteresis). A stale or
    gappy tail is NOT "over": silence must never close a real spike.
    """
    if not series or now - series[-1][0] > STALE_S:
        return False
    tail = _tail(series, CLEAR_N)
    if len(tail) < CLEAR_N:
        return False
    level = median + 0.6 * (threshold - median)
    return all(v < level for _, v in tail)


# ----------------------------------------------------------------------- wording (composed at display time)

def fmt(rule: SpikeRule, v: Optional[float]) -> str:
    if v is None:
        return "?"
    if rule.unit == "%":
        return f"{v:.0f}%"
    if rule.unit == "B/s":
        return f"{v / MB:.1f} MB/s" if v >= 0.1 * MB else f"{v / 1000:.0f} KB/s"
    return f"{v:,.0f}"


_WHEN = {"short": "in a single sample", "sudden": "within about a minute", "ramp": "gradually"}

GROUP_STEPS: Dict[str, List[str]] = {
    "cpu": ["Open Task Manager > Processes and sort by CPU to see what is busy.",
            "If it is a build, game, video export or Docker job you started, it is expected and will clear by itself."],
    "memory": ["Open Task Manager > Processes and sort by Memory.", "Restart the biggest app if it keeps growing (a leak)."],
    "paging": ["Windows is pushing memory out to disk: close heavy apps or restart the one using the most memory."],
    "disk": ["Open Task Manager > Performance > Disk, or Resource Monitor > Disk, to see which program is writing or reading.",
             "If you did not start a backup, sync, install, game update or large copy, treat heavy disk writing as suspicious: "
             "mass file changes are also how ransomware behaves. Check the Ransomware panel on the Security page."],
    "network": ["Open Resource Monitor > Network to see which program is sending or receiving.",
                "A large upload you did not start (not a backup, cloud sync, video call or Windows Update) may be data leaving the laptop."],
    "processes": ["A burst of new programs is normal for installers and builds. If nothing like that is running, "
                  "check Task Manager > Details for unfamiliar names, and run a Defender scan."],
    "connections": ["A burst of connections is normal for a browser with many tabs or a torrent/Docker client.",
                    "If nothing like that is running, open Resource Monitor > Network > TCP Connections and look for an unfamiliar program."],
}

THREAT_EXTRA = {
    "disk": "Heavy unexplained disk writing can be ransomware: check the Ransomware panel on the Security page.",
    "network": "A large upload nobody started can be data leaving the laptop: Resource Monitor > Network shows which program.",
}

CAUSE_LINE = {
    "user": "This matches what you are doing right now, so it looks like normal use.",
    "app": "One of your regular apps is responsible, so it looks like normal use.",
    "os": "Windows itself is busy (update, Defender scan or maintenance); this usually finishes on its own.",
    "threat": "This is NOT explained by your activity, your apps or Windows. It could be malware: treat it as a security warning.",
    "unknown": "Habitus cannot tell whether this is normal use. If you were compiling, running Docker, gaming, "
               "backing up or updating Windows, it is probably that.",
    "static": "",
}


def explain(rule: SpikeRule, ev: Dict[str, Any]) -> List[str]:
    """Why this fired, as plain statements built from the numbers (shown on the alert as 'why')."""
    med, thr = ev.get("median"), ev.get("threshold")
    out = []
    if ev.get("cold"):
        out.append(f"{rule.label} reached {fmt(rule, ev['value'])}, above the fixed critical level of {fmt(rule, thr)}. "
                   "Habitus has not watched this device long enough to know its normal level yet.")
    else:
        out.append(f"{rule.label} is {fmt(rule, ev['value'])}; this device normally runs around {fmt(rule, med)}.")
        bits = []
        if ev.get("ratio"):
            bits.append(f"{ev['ratio']}x its normal level")
        if ev.get("z") is not None:
            bits.append(f"{ev['z']} typical swings above normal")
        out.append("That is " + " and ".join(bits) + f", and it rose {_WHEN.get(ev.get('kind'), 'gradually')}." if bits else "")
        out.append(f"Normal was learned from {ev.get('n_base', 0):,} earlier samples (the last 6 hours), "
                   "ignoring earlier spikes so they do not become the new normal.")
    return [x for x in out if x]


def compose(rule: SpikeRule, level: str, ev: Dict[str, Any], cause: str = "unknown", top: Optional[Sequence[str]] = None,
            reasons: Optional[Sequence[str]] = None) -> Dict[str, Any]:
    """{title, summary, steps, why} for an alert card or notification."""
    word = "Critical" if level == "crit" else "Unusual"
    title = f"{word} {rule.label.lower()} spike: {fmt(rule, ev.get('value'))}"
    if not ev.get("cold") and ev.get("median") is not None:
        title += f" (normally {fmt(rule, ev['median'])})"
    summary = CAUSE_LINE.get(cause, CAUSE_LINE["unknown"])
    if top:
        summary = f"{summary} Biggest users: {', '.join(top)}.".strip()
    if cause == "threat" and reasons:
        summary = f"{summary} Why: {reasons[0]}.".strip()
    if cause == "threat":
        from telemetry.advisor import THREAT_STEPS
        steps = list(THREAT_STEPS)
        if rule.group in THREAT_EXTRA:
            steps.insert(1, THREAT_EXTRA[rule.group])
    else:
        steps = list(GROUP_STEPS.get(rule.group, []))
    return {"title": title, "summary": summary, "steps": steps[:5], "why": explain(rule, ev)}
