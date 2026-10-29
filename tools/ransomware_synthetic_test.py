#!/usr/bin/env python3
"""
tools/ransomware_synthetic_test.py: prove, on THIS machine, that the file watcher and the ransomware scorer react the way they should.

It needs no server, no consent and no network. It makes a temporary folder, writes harmless plain-text files into it, renames and rewrites
them the way ransomware does (nothing is encrypted, nothing outside the temporary folder is read or changed), and checks what the real
watcher reports and what the scorer concludes. The folder is deleted at the end.

  python tools/ransomware_synthetic_test.py
  python tools/ransomware_synthetic_test.py --keep      # leave the temp folder for inspection

Scenarios and what must happen:
  archive_extract   600 photos unpacked into 40 folders     -> no indicator, or low confidence
  document_edits    300 existing documents saved again      -> no indicator, or low confidence
  lock_and_rename   300 documents rewritten + renamed to *.docx.locked + ransom-note-like files in every folder -> medium or high confidence
Exit code 0 only if all three behave. This is a test of detection logic on synthetic activity; it says nothing about real malware.
"""
from __future__ import annotations

import argparse
import os
import shutil
import sys
import tempfile
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from telemetry import file_watcher as fw, ransomware as rw  # noqa: E402


def parse(ts: str) -> float:
    return datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()


def make(root: Path, n: int, ext: str = "docx", folders: int = 12) -> List[Path]:
    out = []
    for i in range(n):
        d = root / f"folder{i % folders}"
        d.mkdir(exist_ok=True)
        p = d / f"file{i}.{ext}"
        p.write_text("synthetic content " + str(i), encoding="utf-8")
        out.append(p)
    return out


def settle(w: fw.FileWatcher, seconds: float = 2.5) -> Optional[Dict[str, Any]]:
    """Let the OS deliver its events, then close the current window and return it."""
    time.sleep(seconds)
    if w.polling:
        w.tick()                                          # the polling fallback only notices changes when asked
    win = w.agg.flush(time.time() + 20, force=True)
    if win is None and w.pending:                         # tick() may already have closed the window itself
        win = w.pending.pop()
    return win


def judge(win: Optional[Dict[str, Any]]) -> Tuple[str, Optional[Dict[str, Any]]]:
    if not win:
        return "none", None
    r = rw.assess([win], parse(win["start"]) + 10, parse)
    return (r["confidence"] if r else "none"), r


def scenario(name: str, root: Path, prepare: Callable[[Path], List[Path]], act: Callable[[Path, List[Path]], None]) -> Dict[str, Any]:
    sub = root / name
    sub.mkdir()
    files = prepare(sub)
    w = fw.FileWatcher([str(sub)], io_reader=lambda: {})
    if not w.start():
        return {"name": name, "error": "watcher could not start"}
    try:
        settle(w, 1.5)                                    # setup activity is its own window, discarded
        w.pending.clear()
        act(sub, files)
        win = settle(w)
    finally:
        w.stop()
    level, r = judge(win)
    return {"name": name, "backend": "polling" if w.polling else "event-driven", "level": level, "window": win,
            "signals": [s.get("id") for s in (r or {}).get("signals", [])]}


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Synthetic ransomware-behaviour self-test (temp folder, plain text, nothing encrypted).")
    ap.add_argument("--keep", action="store_true")
    a = ap.parse_args(argv)
    root = Path(tempfile.mkdtemp(prefix="habitus_synth_"))
    results = []
    try:
        results.append(scenario("archive_extract", root, lambda d: [], lambda d, f: make(d, 600, "jpg", 40)))

        def edit(d: Path, files: List[Path]) -> None:
            for p in files:
                p.write_text("saved again", encoding="utf-8")
        results.append(scenario("document_edits", root, lambda d: make(d, 300), edit))

        def lock(d: Path, files: List[Path]) -> None:
            for p in files:
                p.write_text("synthetic scrambled", encoding="utf-8")
                os.rename(p, str(p) + ".locked")
            for sub in {p.parent for p in files}:
                (sub / "HOW_TO_DECRYPT_FILES.txt").write_text("synthetic note", encoding="utf-8")
        results.append(scenario("lock_and_rename", root, lambda d: make(d, 300), lock))
    finally:
        if a.keep:
            print("kept:", root)
        else:
            shutil.rmtree(root, ignore_errors=True)
    ok = True
    for r in results:
        if "error" in r:
            print(f"{r['name']:<16} ERROR {r['error']}")
            ok = False
            continue
        w = r["window"] or {}
        want = {"archive_extract": ("none", "low"), "document_edits": ("none", "low"), "lock_and_rename": ("medium", "high")}[r["name"]]
        good = r["level"] in want
        ok &= good
        print(f"{r['name']:<16} {'PASS' if good else 'FAIL'}  level={r['level']:<6} expected {'/'.join(want):<12} backend={r['backend']:<12} "
              f"created={w.get('created', 0)} modified={w.get('modified', 0)} renamed={w.get('renamed', 0)} double_ext={w.get('double_ext', 0)} "
              f"notes={w.get('note_like', 0)} signals={','.join(r['signals']) or '-'}")
    print("RESULT:", "all scenarios behaved" if ok else "A SCENARIO DID NOT BEHAVE")
    print("Temporary folder", "kept" if a.keep else "removed", "- no file outside it was touched. This tests detection on synthetic activity only.")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
