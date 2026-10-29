"""
src/telemetry/ransomware.py: judging mass file activity ("ransomware indicators"). Pure functions: no I/O, no clock.

The laptop-side watcher (file_watcher.py) reports, every ~10 seconds, only COUNTS: how many files were created,
changed, deleted and renamed in the watched folders, how many folders were touched, how often each file extension
appeared, and a few flags (ransom-note-like names, program files changed, backup locations touched). This module
turns the newest minute of those windows into an evidence score.

What it is: an early-warning signal built from behaviour that real ransomware shows (many files changed fast, renamed
with a new extension, notes dropped in many folders, backups touched, one odd program doing the writing).
What it is not: proof. A backup tool, a photo import, an unzip or a build can look similar for a moment. So the result
is an evidence score with a confidence level and the observed numbers, never a verdict. Each signal's wording and
threshold lives in ransomware_catalog.yaml; the damper rules lower the score for patterns that look benign.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

import yaml

RISKY_LOCS = {"temp", "downloads"}
TRUSTED_LOCS = {"system", "program_files"}
UNTRUSTED_SIGS = {"unsigned", "invalid"}


@lru_cache(maxsize=1)
def load_catalog(path: Optional[str] = None) -> Dict[str, Any]:
    p = Path(path) if path else Path(__file__).with_name("ransomware_catalog.yaml")
    raw = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    raw["_common"] = {str(x).lower() for x in raw.get("common_extensions", [])}
    return raw


def _sum(ws: Sequence[Dict[str, Any]], key: str) -> int:
    return sum(int(w.get(key) or 0) for w in ws)


def aggregate(ws: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    """Combine consecutive windows into one picture of the span."""
    exts: Dict[str, int] = {}
    for w in ws:
        for e in w.get("exts") or []:
            exts[e["ext"]] = exts.get(e["ext"], 0) + int(e["n"])
    writers: Dict[str, Dict[str, Any]] = {}
    for w in ws:
        for wr in w.get("writers") or []:
            cur = writers.setdefault(wr["proc"], {"proc": wr["proc"], "mb": 0.0, "loc": wr.get("loc", "unknown"), "sig": wr.get("sig", "unknown")})
            cur["mb"] += float(wr.get("mb") or 0)
    wlist = sorted(writers.values(), key=lambda x: -x["mb"])
    total_mb = sum(x["mb"] for x in wlist)
    created, modified, deleted, renamed = (_sum(ws, k) for k in ("created", "modified", "deleted", "renamed"))
    return {
        "created": created, "modified": modified, "deleted": deleted, "renamed": renamed,
        "changes": created + modified + deleted + renamed,
        "dirs": max((int(w.get("dirs") or 0) for w in ws), default=0),     # max, not sum: the same folders recur across windows
        "double_ext": _sum(ws, "double_ext"), "note_like": _sum(ws, "note_like"),
        "exec_changed": _sum(ws, "exec_changed"), "backup_touch": _sum(ws, "backup_touch"),
        "dropped": _sum(ws, "dropped"), "overflow": any(w.get("overflow") for w in ws),
        "exts": sorted(({"ext": k, "n": v} for k, v in exts.items()), key=lambda x: -x["n"])[:8],
        "writers": wlist[:3], "writer_share": (wlist[0]["mb"] / total_mb) if wlist and total_mb > 0 else None,
        "seconds": round(sum(float(w.get("secs") or 0) for w in ws), 1), "windows": len(ws),
    }


def score_span(agg: Dict[str, Any], cat: Dict[str, Any]) -> Tuple[int, List[Dict[str, Any]]]:
    th, pts = cat["thresholds"], cat["points"]
    signals: List[Dict[str, Any]] = []

    def add(sid: str, n: Any, p: Optional[int] = None) -> None:
        signals.append({"id": sid, "n": n, "points": pts[sid] if p is None else p})

    ch = agg["changes"]
    if ch >= th["heavy_changes"]:
        add("heavy_changes", ch)
        if ch >= th["very_heavy_changes"]:
            add("very_heavy_changes", ch)
    if agg["dirs"] >= th["spread_dirs"] and ch >= th["heavy_changes"] // 3:
        add("spread_dirs", agg["dirs"])
    if agg["renamed"] >= th["mass_rename"] or (agg["renamed"] >= th["mass_rename"] // 2 and ch and agg["renamed"] / ch >= th["rename_ratio"]):
        add("mass_rename", agg["renamed"])
    unfamiliar = [e for e in agg["exts"] if e["ext"] and e["ext"] not in cat["_common"]]
    if unfamiliar and unfamiliar[0]["n"] >= th["unfamiliar_ext_files"]:
        add("unfamiliar_ext_files", unfamiliar[0]["n"])
    if agg["double_ext"] >= th["double_ext"]:
        add("double_ext", agg["double_ext"])
    if agg["note_like"] >= th["note_files"]:
        add("note_files", agg["note_like"])
    if agg["deleted"] >= th["mass_delete"]:
        add("mass_delete", agg["deleted"])
    if agg["backup_touch"] >= th["backup_touch"]:
        add("backup_touch", agg["backup_touch"])
    if agg["exec_changed"] >= th["exec_changed"]:
        add("exec_changed", agg["exec_changed"])
    if agg["overflow"]:
        add("overflow", agg["dropped"])
    wr = agg["writers"][0] if agg["writers"] else None
    if wr and agg["writer_share"] is not None and agg["writer_share"] >= th["writer_share"] and ch >= th["heavy_changes"] // 3:
        if wr["loc"] in RISKY_LOCS or wr["sig"] == "invalid":
            add("writer_risky", wr["proc"])
        elif wr["sig"] == "unsigned" and wr["loc"] not in TRUSTED_LOCS:
            add("writer_unsigned", wr["proc"])

    strong = any(s["id"] in ("unfamiliar_ext_files", "double_ext", "note_files", "backup_touch") for s in signals)
    score = sum(s["points"] for s in signals)
    if not strong and ch >= th["heavy_changes"]:
        # Benign-looking bulk work: almost only new files, nothing renamed, nothing odd.
        if agg["created"] / ch >= 0.9 and agg["renamed"] == 0:
            score += pts["bulk_create_damper"]
            signals.append({"id": "bulk_create_damper", "n": agg["created"], "points": pts["bulk_create_damper"]})
        if wr and wr["sig"] in ("signed", "microsoft") and wr["loc"] in TRUSTED_LOCS and (agg["writer_share"] or 0) >= th["writer_share"]:
            score += pts["signed_writer_damper"]
            signals.append({"id": "signed_writer_damper", "n": wr["proc"], "points": pts["signed_writer_damper"]})
    return max(0, score), signals


def level_for(score: int, cat: Dict[str, Any]) -> Optional[Tuple[str, str]]:
    for name in ("high", "medium", "low"):
        lv = cat["levels"][name]
        if score >= lv["min_score"]:
            return name, lv["severity"]
    return None


def assess(windows: Sequence[Dict[str, Any]], now: float, parse_ts, cat: Optional[Dict[str, Any]] = None) -> Optional[Dict[str, Any]]:
    """
    windows: the device's recent file-activity windows, each with an ISO `start`. parse_ts converts it to epoch.
    Tries every minute-long span that ends at one of the windows in the last `history_s` seconds (so a burst that was
    ingested late is still judged on its own minute) and returns the strongest, or None when nothing reaches the
    lowest level. {score, confidence, severity, signals, stats, peak_start, peak_end}.
    """
    cat = cat or load_catalog()
    horizon = cat["window"]["history_s"]
    judge = cat["window"]["judge_s"]
    ws = []
    for w in windows:
        t = parse_ts(w.get("start"))
        if t is not None and now - horizon <= t <= now + 120:
            ws.append((t, w))
    ws.sort(key=lambda x: x[0])
    best: Optional[Dict[str, Any]] = None
    for i, (end_t, _w) in enumerate(ws):
        span = [w for t, w in ws[: i + 1] if t > end_t - judge]
        agg = aggregate(span)
        score, signals = score_span(agg, cat)
        lv = level_for(score, cat)
        if lv is None:
            continue
        if best is None or score > best["score"]:
            best = {"score": score, "confidence": lv[0], "severity": lv[1], "signals": signals, "stats": agg,
                    "peak_start": span[0].get("start"), "peak_end": span[-1].get("start")}
    return best


# ----------------------------------------------------------------------- wording (composed at display time)

SIGNAL_TEXT = {
    "heavy_changes": "{n:,} files were created, changed, deleted or renamed within a minute.",
    "very_heavy_changes": "That is an extreme rate for a laptop ({n:,} in a minute).",
    "spread_dirs": "The changes were spread over {n} different folders.",
    "mass_rename": "{n:,} files were renamed within a minute.",
    "unfamiliar_ext_files": "{n:,} files ended up with the same unusual file extension.",
    "double_ext": "{n:,} files were renamed by adding a new extension to the old name (for example report.docx became report.docx.something).",
    "note_files": "{n} new files have names that look like a ransom note.",
    "mass_delete": "{n:,} files were deleted within a minute.",
    "backup_touch": "{n} changes touched backup or recovery locations or backup-type files.",
    "exec_changed": "{n} program files (.exe, .dll, scripts) were created or changed.",
    "overflow": "Windows dropped {n:,} file events because there were too many to report.",
    "writer_risky": "{n} did most of the writing and runs from a Temp/Downloads folder or has an invalid signature.",
    "writer_unsigned": "{n} did most of the writing and is not digitally signed.",
    "bulk_create_damper": "Almost all of it was new files with nothing renamed, which looks like an unzip, install or download. (lowers the score)",
    "signed_writer_damper": "A signed program from Windows or Program Files did the writing. (lowers the score)",
}

CONFIDENCE_TEXT = {
    "high": "Several independent signs of ransomware-like behaviour are present together.",
    "medium": "More than one sign of ransomware-like behaviour is present.",
    "low": "An unusual amount of file activity. This alone does not mean anything is wrong.",
}

BENIGN = ["A backup or sync tool (OneDrive, Google Drive, Dropbox, File History) catching up.",
          "Unzipping an archive, importing photos, a git checkout, an installer or a build.",
          "An antivirus scan or a large cleanup you started."]

STEPS_HIGH = [
    "If you did not start a large file operation, disconnect from Wi-Fi/Ethernet now and keep the laptop on (shutting down can lose evidence).",
    "Open Task Manager > Details and sort by Disk; end any program you do not recognise. Do not open the renamed files.",
    "Check the files yourself: do documents in Documents/Desktop have a new strange extension, or are there new text files with instructions?",
    "If files are being encrypted, do not pay or contact anyone yet. Restore from an offline backup, and use a different, trusted device for passwords.",
    "Run a full Microsoft Defender scan and turn on Controlled folder access (Windows Security > Virus & threat protection > Ransomware protection).",
]
STEPS_LOW = [
    "If you just unzipped, synced, imported or built something, this is probably it and needs nothing.",
    "Otherwise open Task Manager > Details, sort by Disk, and check which program is busy.",
    "Turn on Controlled folder access (Windows Security > Virus & threat protection > Ransomware protection) as a safety net.",
]


def describe(data: Dict[str, Any]) -> Dict[str, Any]:
    """{title, summary, steps, evidence, signals, benign} for a finding built from assess()."""
    conf = data.get("confidence", "low")
    st = data.get("stats", {})
    title = {"high": "Possible ransomware activity: many files are being changed and renamed",
             "medium": "Unusual mass file activity with ransomware-like signs",
             "low": "Unusual amount of file activity"}[conf]
    summary = CONFIDENCE_TEXT[conf] + f" Evidence score {data.get('score')} (confidence: {conf}). This is a warning from behaviour, not proof."
    signals = []
    for s in data.get("signals", []):
        t = SIGNAL_TEXT.get(s["id"])
        if t:
            signals.append({"id": s["id"], "points": s["points"], "text": t.format(n=s["n"])})
    return {"title": title, "summary": summary, "steps": STEPS_HIGH if conf != "low" else STEPS_LOW,
            "signals": signals, "benign": BENIGN,
            "evidence": [{"label": k, "value": str(v)} for k, v in (
                ("Files changed (1 min)", f"{st.get('changes', 0):,}"), ("Renamed", st.get("renamed")), ("Created", st.get("created")),
                ("Deleted", st.get("deleted")), ("Folders touched", st.get("dirs")),
                ("Most common new extension", (st.get("exts") or [{}])[0].get("ext") or None)) if v not in (None, "", 0, "0")]}
