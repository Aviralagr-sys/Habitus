"""
src/telemetry/advisor.py — sustained-threshold detection and plain-language "what to do" advice.

Pure functions, no I/O. Nothing free-text is ever stored: advice is built from
(metric, level, cause) at display time, in line with the alert store's no-free-text rule.
Rate counters (network, disk IO, connections) have no universal limit; those stay with the
statistical detector. These rules cover metrics that have a real absolute limit.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence

LEVEL_RANK = {"none": 0, "warn": 1, "crit": 2}
NOMINAL_INTERVAL_S = 15.0


@dataclass(frozen=True)
class Rule:
    key: str                              # live sample key, e.g. "mem.percent"
    label: str
    warn: float
    crit: float
    unit: str = "%"
    below: bool = False                   # breach when value is at or under the limit (battery)
    sustain: int = 4                      # consecutive samples that must breach (~15 s each)
    clear: float = 5.0                    # hysteresis: must retreat this far past `warn` to resolve
    triage_metric: Optional[str] = None   # name triage.py understands; None = steady condition, not a spike
    only_if: Optional[tuple] = None       # (sample key, required value)


RULES = (
    Rule("mem.percent", "Memory (RAM)", 90, 97, sustain=20, clear=10, triage_metric="memory.percent"),
    Rule("swap.percent", "Swap / page file", 50, 80, sustain=8),
    Rule("cpu.percent_total", "CPU", 85, 95, sustain=12, triage_metric="cpu.percent_total"),
    Rule("disk.usage_percent_max", "Disk space", 90, 95, sustain=1, clear=2),
    Rule("sys.temp_max_c", "CPU temperature", 85, 95, unit="°C", sustain=8),
    Rule("gpu.temp_c", "GPU temperature", 87, 93, unit="°C", sustain=8),
    Rule("sys.battery_percent", "Battery", 20, 10, below=True, sustain=2, only_if=("sys.battery_plugged", 0)),
)

TIPS: Dict[str, List[str]] = {
    "mem.percent": [
        "Close apps and browser tabs you aren't using; browsers are usually the biggest RAM users.",
        "Restart the heaviest app (long-running browsers, IDEs and game launchers slowly leak memory).",
        "Open Task Manager > Processes and sort by Memory to see exactly what is using it.",
        "If this happens daily, the workload has outgrown your RAM; consider an upgrade.",
    ],
    "swap.percent": [
        "Windows is pushing memory to disk, which makes everything slow; close heavy apps first.",
        "Restart the app using the most memory, or reboot if the machine has been up for days.",
        "Make sure the system drive has free space; a full disk makes the page file struggle.",
    ],
    "cpu.percent_total": [
        "Open Task Manager > Processes and sort by CPU to find the busy app.",
        "Close or pause what you aren't using (extra IDE windows, video calls, background sync).",
        "Plug in and switch to a balanced power plan; check the laptop's vents aren't blocked.",
    ],
    "disk.usage_percent_max": [
        "Run Settings > System > Storage > Temporary files, and empty the Recycle Bin.",
        "Uninstall apps you no longer use and clear your Downloads folder.",
        "Move large videos and old projects to an external drive or cloud storage.",
    ],
    "sys.temp_max_c": [
        "Make sure vents are clear and the laptop is on a hard flat surface, not a bed or lap.",
        "Close heavy apps to let the CPU cool down; use a cooling pad if this is routine.",
        "If it stays hot at idle, a runaway process or dust-clogged fan is likely; check Task Manager.",
    ],
    "gpu.temp_c": [
        "Lower the game's frame-rate cap or graphics preset; an uncapped game runs the GPU flat out.",
        "Keep the vents clear and raise the back of the laptop; a cooling pad helps if this is routine.",
        "If it is hot with no game or video running, check Task Manager > Performance > GPU for what is using it.",
    ],
    "sys.battery_percent": [
        "Plug in the charger now.",
        "Turn on Battery saver and lower screen brightness if you can't plug in.",
        "Save your work in case the laptop shuts down.",
    ],
}

# For these metrics the first generic tip is a catch-all that specific, named advice replaces.
CATCH_ALL_FIRST = {"mem.percent", "cpu.percent_total"}

# What to try when the load is genuine use. Keyed by process-catalog category, with a generic fallback.
ACTIVITY_TIPS: Dict[str, List[str]] = {
    "developer_tools": [
        "Stop dev servers, containers or emulators you aren't using.",
        "Exclude node_modules and build folders from antivirus and IDE indexing.",
    ],
    "browser": [
        "Close unused tabs and turn on the browser's Memory/Energy saver.",
        "Disable heavy extensions.",
    ],
    "media": [
        "Lower the video quality (for example 4K to 1080p) and close other apps while it plays.",
    ],
    "_default": [
        "If this is a game or other heavy app: lower graphics settings, cap the frame rate, close the launcher and browser.",
    ],
}

CAUSE_TEXT = {
    "user": "This matches what you're doing right now, so it looks like normal use.",
    "app": "One of your regular apps is responsible, so it looks like normal use.",
    "os": "Windows itself is busy (update, Defender scan or maintenance); this usually finishes on its own.",
    "threat": "This is NOT explained by your activity, your apps or Windows. It could be malware: treat it as a security warning.",
    "unknown": "The cause can't be determined because Activity awareness is off, so I can't see which app is using it.",
    "static": "",
}

THREAT_STEPS = [
    "Open Task Manager and look for processes you don't recognise (sort by CPU or Memory).",
    "Run a full Microsoft Defender scan: Windows Security > Virus & threat protection > Scan options > Full scan.",
    "If usage stays high and you can't find the cause, turn Wi-Fi off to cut off any outside connection.",
    "Change important passwords from a different, trusted device if you suspect a compromise.",
]

UNKNOWN_STEP = "To see which app is responsible, turn on Activity awareness (the Activity page in the dashboard). It needs your consent and stays off until you allow it."
UNRECOGNISED_TEXT = "Mostly programs I don't recognise are using it, so I can't call it normal use or a threat."


def cause_of(verdict: Optional[str]) -> str:
    """Map a triage verdict to user/app/os/threat/unknown. Unrecognised verdicts fail loud as threat."""
    v = verdict or ""
    if v in ("", "insufficient_context"):
        return "unknown"
    if v in ("explained_user", "explained_app", "explained_os"):
        return v.split("_", 1)[1]
    if v.startswith("explained_"):
        return "user"
    return "threat"


def _parse(ts: str) -> datetime:
    dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _val(sample: Dict[str, Any], key: str) -> Optional[float]:
    v = (sample.get("metrics") or {}).get(key)
    return float(v) if isinstance(v, (int, float)) else None


def _hit(rule: Rule, value: float, limit: float) -> bool:
    return value <= limit if rule.below else value >= limit


def _active(rule: Rule, sample: Dict[str, Any]) -> bool:
    return rule.only_if is None or _val(sample, rule.only_if[0]) == float(rule.only_if[1])


def evaluate(rule: Rule, samples: Sequence[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """
    samples: oldest -> newest [{"ts": iso, "metrics": {...}}].
    Returns {"level", "value", "since"} when the last `rule.sustain` samples all breach, else None.
    A short tail, a missing value, or a gap (sleep/outage) fails closed: no claim of "sustained".
    """
    tail = list(samples[-rule.sustain:])
    if len(tail) < rule.sustain:
        return None
    if (_parse(tail[-1]["ts"]) - _parse(tail[0]["ts"])).total_seconds() > rule.sustain * NOMINAL_INTERVAL_S * 3:
        return None
    vals = []
    for s in tail:
        v = _val(s, rule.key)
        if v is None or not _active(rule, s):
            return None
        vals.append(v)
    mildest = max(vals) if rule.below else min(vals)
    if _hit(rule, mildest, rule.crit):
        level = "crit"
    elif _hit(rule, mildest, rule.warn):
        level = "warn"
    else:
        return None
    since = tail[-1]["ts"]
    for s in reversed(samples):
        v = _val(s, rule.key)
        if v is None or not _hit(rule, v, rule.warn):
            break
        since = s["ts"]
    return {"level": level, "value": vals[-1], "since": since}


def cleared(rule: Rule, samples: Sequence[Dict[str, Any]]) -> bool:
    """True when the condition is over: not applicable now, or `sustain` samples all well clear of `warn`."""
    if samples and not _active(rule, samples[-1]):
        return True
    tail = list(samples[-rule.sustain:])
    if len(tail) < rule.sustain:
        return False
    margin = rule.warn + rule.clear if rule.below else rule.warn - rule.clear
    for s in tail:
        v = _val(s, rule.key)
        if v is None or (v <= margin if rule.below else v >= margin):
            return False
    return True


def compose(rule: Rule, level: str, value: float, cause: str,
            top: Optional[Sequence[str]] = None, category: Optional[str] = None,
            consumers: Optional[Sequence[Dict[str, Any]]] = None, activity: Optional[Dict[str, Any]] = None,
            reasons: Optional[Sequence[str]] = None) -> Dict[str, Any]:
    """Build {"title", "summary", "steps"} for a notification or UI card.
    `consumers`/`activity`/`reasons` come from telemetry.activity (Activity awareness) when the person allowed it."""
    from telemetry.activity import DOING, describe_consumers, tips_for
    word = "low" if rule.below else "high"
    lead = f"Critically {word}" if level == "crit" else word.capitalize()
    title = f"{lead} {rule.label}: {value:.0f}{rule.unit}"
    metric = "mem" if rule.key.startswith(("mem", "swap")) else "cpu"
    summary = CAUSE_TEXT.get(cause, "")
    if consumers and cause == "unknown":
        summary = UNRECOGNISED_TEXT
    if activity and cause in ("user", "app") and activity.get("activity") in DOING:
        summary = f"You were {DOING[activity['activity']]}. {summary}"
    if consumers:
        summary = f"{summary} Biggest users: {describe_consumers(consumers, metric)}.".strip()
    elif top:
        summary = f"{summary} Biggest users: {', '.join(top)}.".strip()
    if cause == "threat" and reasons:
        summary = f"{summary} Why: {reasons[0]}.".strip()
    if cause == "threat":
        steps = list(THREAT_STEPS)
    else:
        steps = []
        specific: List[str] = []
        if cause in ("user", "app", "os", "unknown") and consumers:
            specific = tips_for(consumers)
        elif cause in ("user", "app"):
            specific = list(ACTIVITY_TIPS.get(category or "", ACTIVITY_TIPS["_default"]))
        generic = TIPS.get(rule.key, [])
        if specific and rule.key in CATCH_ALL_FIRST:
            generic = generic[1:]   # the first generic tip is "close what you aren't using"; the specific tips say what
        steps += specific + generic
        if cause == "unknown" and rule.triage_metric and not consumers:
            steps.append(UNKNOWN_STEP)
    return {"title": title, "summary": summary, "steps": steps[:6]}


OFFLINE_METRIC = "agent.offline"


def offline_message(device: str, minutes: float) -> Dict[str, Any]:
    """Text for the 'device stopped reporting' advisory (the monitor raises it; the API renders it)."""
    m = max(1, int(round(minutes or 0)))
    return {"title": f"{device} stopped reporting",
            "summary": f"No data for {m} min while the computer running the monitor was awake, so spikes and threats on it are not being checked. "
                       "The agent has probably crashed or been stopped.",
            "steps": ["Restart it: run server_data\\run_agent.ps1 (it also starts by itself at sign-in).",
                      "If it stops again, read the last lines of server_data\\agent.log for the error.",
                      "If you shut the agent down on purpose, ignore this: it clears as soon as data arrives again."]}
