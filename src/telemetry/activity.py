"""
src/telemetry/activity.py: what is the person doing, and which of it caused this spike?

Pure functions, no I/O except loading the catalog. The sampler (activity_sampler.py) feeds them
per-program totals; nothing here ever sees a window title, URL, command line or file path.

  Catalog.info / resolve_name   program file name -> family (Chrome, Steam, VS Code ...) -> kind
  aggregate                     processes -> top program families (counts + totals, not individual processes)
  classify                      snapshot -> "gaming" | "browser" | "coding" | ... | "away" | "light"
  attribute                     averaged snapshot + metric -> cause (user/app/os/threat/unknown) + top consumers
  tips_for                      consumers -> concrete "how to reduce it" steps
"""

from __future__ import annotations

from collections import defaultdict
from pathlib import Path
import fnmatch
import re
from typing import Any, Dict, Iterable, List, Optional, Sequence

import yaml

AWAY_S = 300            # no keyboard/mouse input for this long = away from the keyboard
LONG_AWAY_S = 600       # away this long and a CPU hog is running: suspicious
MIN_SCORE = 0.06        # below this nothing demanding is running
MAX_APPS = 12           # program families kept per snapshot; the rest is folded into "_other"
OTHER = "_other"
NAME_RE = r"^[\w .()+\-]{1,64}$"
_BAD_CHARS = re.compile(r"[^\w .()+\-]")
RISKY_CLASSES = {"temp", "downloads"}   # a program running from here is how malware usually starts

NON_KIND_LABELS = {"away": "Away from the keyboard", "light": "Light use, nothing heavy running"}

DOING = {  # "you were ..."
    "gaming": "gaming", "launcher": "running a game launcher", "video_call": "on a video call",
    "media": "watching or listening to something", "browser": "browsing the web", "coding": "coding",
    "creative": "doing creative work", "office": "working in Office apps", "chat": "chatting",
    "vm": "running virtual machines or Docker", "away": "away from the keyboard",
    "light": "doing light work",
}

# How to cut the load, by the kind of program that is using it. {label}/{procs}/{mem} are filled in.
KIND_TIPS: Dict[str, List[str]] = {
    "gaming": [
        "{label} is the heaviest thing running. Lower the graphics preset or resolution and cap the frame rate (60 fps is plenty on a laptop).",
        "Close the browser, launcher and chat apps while you play; they keep using memory in the background.",
    ],
    "launcher": ["Quit {label} after the game starts; launchers keep using memory and CPU for no benefit."],
    "video_call": [
        "Turn off your camera or lower video quality for part of the call; share only the window you need, not the whole screen.",
        "Close other apps during the call, and use the browser version of the call app if the desktop app is heavy.",
    ],
    "media": [
        "Lower the video quality (for example 4K to 1080p) and close other apps while it plays.",
        "Use the player's hardware decoding option so the GPU does the work instead of the CPU.",
    ],
    "browser": [
        "{label} is running {procs} processes ({mem}). Close tabs you aren't using, or bookmark them and close the window.",
        "Turn on Memory Saver / Efficiency mode in browser settings and remove extensions you don't need.",
    ],
    "coding": [
        "Close extra editor windows and restart the editor; language servers and extensions leak memory over a long session.",
        "Stop dev servers, containers or emulators you aren't using, and exclude node_modules and build folders from indexing and antivirus.",
    ],
    "creative": [
        "Lower preview quality or proxy resolution, and close other apps while rendering or exporting.",
        "Render or export when you are done working so it doesn't compete with everything else.",
    ],
    "office": ["Close documents and workbooks you finished with; large spreadsheets and Outlook hold a lot of memory."],
    "chat": ["Quit chat apps you aren't actively using; each Electron-based app is a full browser underneath."],
    "vm": [
        "Shut down virtual machines and containers you aren't using (wsl --shutdown stops the WSL memory hog).",
        "Cap its memory: create a .wslconfig file with a memory= limit, or lower the VM's RAM setting.",
    ],
    "system": ["Windows is busy with housekeeping (updates, indexing). It usually finishes on its own; leave the laptop plugged in and idle for a while."],
    "security": ["A security scan is running. Let it finish, or schedule full scans for a time you're away."],
    "sync": ["Pause cloud sync while you work (OneDrive/Dropbox menu > Pause syncing), then resume later."],
    "interpreter": ["{label} is running scripts. If you started them, that's expected; if not, treat it as suspicious and check Task Manager."],
    "unknown": ["Open Task Manager, find {label} and check what it is before closing it."],
}


# --------------------------------------------------------------------------- catalog

def sanitize_name(name: Any) -> str:
    """Program file name -> safe short token. Never raises; returns '' when nothing usable is left."""
    if not isinstance(name, str):
        return ""
    return _BAD_CHARS.sub("", name.replace("\x00", "")).strip()[:64]


class Catalog:
    def __init__(self, data: Dict[str, Any]):
        self.kinds: Dict[str, Dict[str, Any]] = dict(data.get("kinds") or {})
        self.apps: Dict[str, Dict[str, Any]] = {}
        self._names: Dict[str, str] = {}
        self._patterns: List[tuple] = []
        for a in data.get("apps") or []:
            self.apps[a["id"]] = {"id": a["id"], "label": a["label"], "kind": a["kind"]}
            for n in a.get("names") or []:
                self._names.setdefault(str(n).lower(), a["id"])
            for p in a.get("patterns") or []:
                self._patterns.append((str(p).lower(), a["id"]))

    def resolve_name(self, exe_name: str) -> str:
        """File name -> family id, or '?name' for a program the catalog doesn't know."""
        n = sanitize_name(exe_name)
        if not n:
            return "?unnamed"
        low = n.lower()
        app = self._names.get(low)
        if app is None:
            for pat, pid in self._patterns:
                if fnmatch.fnmatchcase(low, pat):
                    app = pid
                    break
        return app or "?" + n

    def info(self, app: str) -> Dict[str, str]:
        """Family id (or '?name' / exe name) -> {"id", "label", "kind"}. Unknown input never raises."""
        if app == OTHER:
            return {"id": OTHER, "label": "Everything else", "kind": "other"}
        if app in self.apps:
            return dict(self.apps[app])
        n = sanitize_name(app[1:] if app.startswith("?") else app)
        fam = self.apps.get(self.resolve_name(n)) if n else None
        if fam and not app.startswith("?"):
            return dict(fam)
        return {"id": "?" + (n or "unnamed"), "label": n or "unnamed program", "kind": "unknown"}

    def kind_label(self, kind: str) -> str:
        return NON_KIND_LABELS.get(kind) or (self.kinds.get(kind) or {}).get("label") or kind


_CATALOG: Optional[Catalog] = None


def load_catalog(path: Optional[Path | str] = None, force: bool = False) -> Catalog:
    global _CATALOG
    if path is None and _CATALOG is not None and not force:
        return _CATALOG
    p = Path(path) if path else Path(__file__).parent / "activity_catalog.yaml"
    with open(p, "r", encoding="utf-8") as f:
        cat = Catalog(yaml.safe_load(f) or {})
    if path is None:
        _CATALOG = cat
    return cat


# --------------------------------------------------------------------------- aggregation

def fmt_mb(mb: float) -> str:
    return f"{mb / 1024:.1f} GB" if mb >= 1024 else f"{mb:.0f} MB"


def aggregate(procs: Iterable[Dict[str, Any]], cat: Catalog, ncores: int = 1,
              risk_of=None, limit: int = MAX_APPS) -> List[Dict[str, Any]]:
    """
    procs: [{"name", "pid", "mem_mb", "cpu_pct"}], cpu_pct as psutil reports it (100 = one core).
    Returns the top `limit` program families {"app","procs","mem_mb","cpu_pct","risk"}; cpu_pct is
    whole-machine %. Everything beyond the top is folded into "_other" so totals still add up.
    `risk_of(pid)` -> "ok" | "suspect" is asked only for each kept family's biggest process.
    """
    ncores = max(1, int(ncores or 1))
    groups: Dict[str, Dict[str, Any]] = {}
    for p in procs:
        app = cat.resolve_name(p.get("name"))
        mem = max(0.0, float(p.get("mem_mb") or 0))
        cpu = max(0.0, float(p.get("cpu_pct") or 0)) / ncores
        g = groups.setdefault(app, {"app": app, "procs": 0, "mem_mb": 0.0, "cpu_pct": 0.0, "_pid": None, "_big": -1.0})
        g["procs"] += 1
        g["mem_mb"] += mem
        g["cpu_pct"] += cpu
        if mem > g["_big"]:
            g["_big"], g["_pid"] = mem, p.get("pid")
    ranked = sorted(groups.values(), key=lambda g: (g["cpu_pct"] * 40 + g["mem_mb"]), reverse=True)
    out: List[Dict[str, Any]] = []
    rest = {"app": OTHER, "procs": 0, "mem_mb": 0.0, "cpu_pct": 0.0, "risk": "ok"}
    for i, g in enumerate(ranked):
        if i < limit:
            risk = "ok"
            if risk_of and g["_pid"] is not None:
                try:
                    risk = "suspect" if risk_of(g["_pid"]) == "suspect" else "ok"
                except Exception:
                    risk = "ok"
            out.append({"app": g["app"], "procs": g["procs"], "mem_mb": round(g["mem_mb"], 1),
                        "cpu_pct": round(min(100.0, g["cpu_pct"]), 2), "risk": risk})
        else:
            rest["procs"] += g["procs"]
            rest["mem_mb"] += g["mem_mb"]
            rest["cpu_pct"] += g["cpu_pct"]
    if rest["procs"]:
        rest["mem_mb"], rest["cpu_pct"] = round(rest["mem_mb"], 1), round(min(100.0, rest["cpu_pct"]), 2)
        out.append(rest)
    return out


# --------------------------------------------------------------------------- classification

def _is_user_kind(cat: Catalog, kind: str) -> bool:
    return bool((cat.kinds.get(kind) or {}).get("user"))


def classify(snap: Dict[str, Any], cat: Optional[Catalog] = None) -> Dict[str, Any]:
    """
    snap: {"mem_total_mb", "idle_s", "fg_app", "apps": [{"app","procs","mem_mb","cpu_pct"}]}
    -> {"activity", "label", "confidence", "reasons", "secondary", "user_present", "fg_kind"}
    Evidence = how much of the machine each kind of program uses + which one is in the foreground.
    """
    cat = cat or load_catalog()
    total = float(snap.get("mem_total_mb") or 0)
    idle = snap.get("idle_s")
    present = idle is None or float(idle) < AWAY_S
    score: Dict[str, float] = defaultdict(float)
    gaming_running = False
    for a in snap.get("apps") or []:
        info = cat.info(a["app"])
        kind = info["kind"]
        if not _is_user_kind(cat, kind):
            continue
        mem_share = (a["mem_mb"] / total) if total else 0.0
        cpu_share = a["cpu_pct"] / 100.0
        w = max(mem_share, cpu_share * 1.5)
        if cat.kinds[kind].get("weak"):
            w *= 0.3
        score[kind] += w
        if kind == "gaming" and (a["cpu_pct"] >= 3 or mem_share >= 0.02):
            gaming_running = True
    fg = cat.info(snap["fg_app"]) if snap.get("fg_app") else None
    fg_kind = fg["kind"] if fg else None
    reasons: List[str] = []
    if fg and _is_user_kind(cat, fg_kind):
        score[fg_kind] += 0.15 if cat.kinds[fg_kind].get("weak") else (0.8 if fg_kind == "gaming" else 0.5)
        reasons.append(f"{fg['label']} is the program you are using right now")
    if gaming_running:
        score["gaming"] += 0.4
    ranked = sorted(((s, k) for k, s in score.items() if s >= MIN_SCORE), reverse=True)
    best = ranked[0][1] if ranked else None
    # Watching a video or sitting in a call means no typing; that is not "away".
    if best is None or (not present and best not in ("media", "video_call", "gaming")):
        activity = "away" if not present else "light"
        conf = "high" if (not present and idle is not None and float(idle) >= LONG_AWAY_S) else "medium"
        if not present:
            reasons.append(f"No keyboard or mouse input for {int(float(idle) // 60)} min")
        bg = [k for _, k in ranked][:3]
        return {"activity": activity, "label": cat.kind_label(activity), "confidence": conf, "reasons": reasons,
                "secondary": [{"kind": k, "label": cat.kind_label(k)} for k in bg],
                "user_present": present, "fg_kind": fg_kind}
    reasons.append(f"{cat.kind_label(best)} programs are using {fmt_mb(sum(x['mem_mb'] for x in snap['apps'] if cat.info(x['app'])['kind'] == best))} of memory")
    conf = "high" if (fg_kind == best or score[best] >= 0.4) else ("medium" if score[best] >= 0.15 else "low")
    return {"activity": best, "label": cat.kind_label(best), "confidence": conf, "reasons": reasons,
            "secondary": [{"kind": k, "label": cat.kind_label(k)} for s, k in ranked[1:4] if s >= 0.15],
            "user_present": present, "fg_kind": fg_kind}


# --------------------------------------------------------------------------- attribution

def _load_pct(a: Dict[str, Any], metric: str, total_mb: float) -> float:
    return (a["mem_mb"] / total_mb * 100.0) if metric == "mem" else a["cpu_pct"]


def attribute(snap: Dict[str, Any], metric: str, cat: Optional[Catalog] = None) -> Dict[str, Any]:
    """
    Who is responsible for a memory ("mem") or CPU ("cpu") spike, using an (averaged) snapshot.
    -> {"cause": user|app|os|threat|unknown|None, "reasons": [...], "consumers": [...top 5...]}
    cause None = not enough data to say anything (no samples, or nothing measurable).
    """
    cat = cat or load_catalog()
    total = float(snap.get("mem_total_mb") or 0)
    if metric == "mem" and not total:
        return {"cause": None, "reasons": [], "consumers": []}
    idle = snap.get("idle_s")
    present = idle is None or float(idle) < AWAY_S
    by_class: Dict[str, float] = defaultdict(float)
    consumers: List[Dict[str, Any]] = []
    unrecognised = 0.0
    for a in snap.get("apps") or []:
        info = cat.info(a["app"])
        load = _load_pct(a, metric, total)
        if info["kind"] == "other":
            continue
        cls = (cat.kinds.get(info["kind"]) or {}).get("cause", "unknown")
        by_class[cls] += load
        if info["kind"] == "unknown":
            unrecognised += load   # programs nobody classified; interpreters are separate on purpose
        consumers.append({"app": info["id"], "label": info["label"], "kind": info["kind"], "class": cls,
                          "procs": a["procs"], "mem_mb": a["mem_mb"], "cpu_pct": a["cpu_pct"],
                          "load_pct": round(load, 1), "risk": a.get("risk", "ok")})
    consumers.sort(key=lambda c: c["load_pct"], reverse=True)
    top = consumers[:5]
    measured = sum(by_class.values())
    if measured < (2.0 if metric == "mem" else 1.0):
        return {"cause": None, "reasons": [], "consumers": top}
    known = by_class["user"] + by_class["os"] + by_class["app"]
    reasons: List[str] = []
    suspects = [c for c in consumers if c["risk"] == "suspect" and c["load_pct"] >= (3.0 if metric == "mem" else 8.0)]
    unk_load = by_class["unknown"]
    big_unknown = unk_load >= (15.0 if metric == "mem" else 25.0)
    if suspects and (big_unknown or unk_load >= known):
        s = suspects[0]
        reasons.append(f"{s['label']} is running from a temporary or Downloads folder and is using "
                       f"{s['load_pct']:.0f}% of {'memory' if metric == 'mem' else 'the CPU'}")
        return {"cause": "threat", "reasons": reasons, "consumers": top}
    for c in consumers[:5]:
        if c["risk"] == "suspect" and c["class"] != "unknown" and c["load_pct"] >= 3.0:
            reasons.append(f"{c['label']} is running from a temporary or Downloads folder (normal for portable apps, odd otherwise)")
    if known >= unk_load:
        cls = max(("user", "os", "app"), key=lambda k: by_class[k])
        if cls == "user" and not present:
            cls = "app"
            reasons.append("your apps are still running while you are away")
        reasons.append(f"{known / (known + unk_load) * 100:.0f}% of the measured load is from programs I recognise")
        return {"cause": cls, "reasons": reasons, "consumers": top}
    away_long = idle is not None and float(idle) >= LONG_AWAY_S
    # Scripts/interpreters don't count here: a long job you left running (or our own analytics) is not a threat by itself.
    if metric == "cpu" and away_long and unrecognised >= 25.0:
        reasons.append(f"You have been away {int(float(idle) // 60)} min and unrecognised programs are using "
                       f"{unrecognised:.0f}% of the CPU")
        return {"cause": "threat", "reasons": reasons, "consumers": top}
    reasons.append(f"{unk_load / measured * 100:.0f}% of the measured load is from programs I don't recognise")
    return {"cause": "unknown", "reasons": reasons, "consumers": top}


TIP_MIN_SHARE = 0.25   # a program gets its own tip only if it carries at least this share of the biggest one's load
NO_TIP_APPS = {"winshell"}   # Explorer/svchost/dwm are always running; "wait for housekeeping" would be wrong advice


def tips_for(consumers: Sequence[Dict[str, Any]], limit: int = 3) -> List[str]:
    """Concrete reduction steps for the biggest recognised consumers, most useful first, no repeats."""
    out: List[str] = []
    seen = set()
    top = max((c.get("load_pct", 0.0) for c in consumers), default=0.0)
    for c in consumers:
        if c["kind"] in seen or c["kind"] not in KIND_TIPS or c.get("app") in NO_TIP_APPS:
            continue
        if c.get("load_pct") is not None and c["load_pct"] < max(2.0, top * TIP_MIN_SHARE):
            continue
        seen.add(c["kind"])
        for t in KIND_TIPS[c["kind"]]:
            out.append(t.format(label=c["label"], procs=c["procs"], mem=fmt_mb(c["mem_mb"])))
            break  # one headline step per kind; the second tip would just repeat the generic advice
        if len(out) >= limit:
            break
    return out


def describe_consumers(consumers: Sequence[Dict[str, Any]], metric: str, n: int = 3) -> str:
    parts = []
    for c in consumers[:n]:
        what = fmt_mb(c["mem_mb"]) if metric == "mem" else f"{c['cpu_pct']:.0f}% CPU"
        multi = f" ({c['procs']} processes)" if c["procs"] > 1 else ""
        parts.append(f"{c['label']}{multi} {what}")
    return ", ".join(parts)


NOTICE_VERSION = 1
RETENTION_DAYS = 7

NOTICE: Dict[str, Any] = {
    "version": NOTICE_VERSION,
    "title": "Activity awareness",
    "purpose": "Tells you which app or activity (gaming, many browser tabs, video, coding...) is behind a spike in memory or CPU, so alerts can say what to close instead of just 'usage is high'.",
    "collects": [
        "The names of the programs that are running and, for each program, how many copies, how much memory and how much CPU they use (for example: Chrome, 34 processes, 5.1 GB).",
        "The name of the program in the foreground (for example 'Code'), never what is in its window.",
        "How many seconds since the last keyboard or mouse input, to tell 'working' from 'away'. Not what was typed or clicked.",
        "A coarse folder class of each program (system, Program Files, user profile, temp, downloads), checked in memory only to spot a program disguised as another. The path itself is never stored or sent.",
    ],
    "never": [
        "Window titles, tab titles, web addresses (URLs) or browsing history.",
        "Keystrokes, mouse clicks, screenshots, clipboard, microphone or camera.",
        "File names, folder names, document contents, or any program's command line.",
        "Network traffic or the sites and servers you connect to.",
    ],
    "stays": [
        "The activity label is worked out by fixed rules from the open-source catalog, on the dashboard server you run. No AI service or outside server is called.",
        "Data goes only to the dashboard server you run yourself and is stored in its local database file.",
        f"Records are deleted automatically after {RETENTION_DAYS} days.",
    ],
    "controls": [
        "You can turn this off at any time. Collection stops within seconds.",
        "'Delete my activity data' removes everything stored for this device immediately.",
        "'Show what is stored' lists the exact records, so you can check this notice against reality.",
        "Nothing is collected until you press Allow. Closing the activity sampler also stops it.",
    ],
}
