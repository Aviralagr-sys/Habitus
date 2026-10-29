"""Ransomware indicators: the file-activity watcher (counts only) and the evidence scorer. Uses real temporary folders
and synthetic names only. Never touches user data, never encrypts anything."""
import os
import sys
import time
from datetime import datetime, timezone

import pytest

from telemetry import file_watcher as fw, ransomware as rw

T0 = 1_793_000_000.0


def parse(ts):
    return datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()


class Clock:
    def __init__(self, t=T0):
        self.t = t

    def __call__(self):
        return self.t

    def advance(self, s):
        self.t += s


def burst(agg, n, action="created", ext="docx", folders=1, prefix="Documents"):
    for i in range(n):
        agg.add(action, os.path.join(prefix, f"d{i % folders}", f"f{i}.{ext}"))


def win(**kw):
    base = {"start": datetime.fromtimestamp(T0, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "secs": 10, "created": 0, "modified": 0,
            "deleted": 0, "renamed": 0, "dirs": 1, "exts": [], "double_ext": 0, "note_like": 0, "exec_changed": 0, "backup_touch": 0,
            "dropped": 0, "overflow": False}
    base.update(kw)
    return base


def at(i, **kw):
    w = win(**kw)
    w["start"] = datetime.fromtimestamp(T0 + 10 * i, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return w


def assess(ws, now=None):
    return rw.assess(ws, now or (T0 + 10 * len(ws) + 5), parse)


# ---- the aggregator: counts, never names ------------------------------------------------------------

def test_window_summary_has_counts_and_no_names():
    clock = Clock()
    agg = fw.Aggregator(clock=clock)
    burst(agg, 30, "created", "docx", folders=3)
    agg.add("renamed", os.path.join("Documents", "a", "report.docx.locked"), os.path.join("Documents", "a", "report.docx"))
    agg.add("created", os.path.join("Documents", "a", "HOW_TO_DECRYPT_FILES.txt"))
    agg.add("created", os.path.join("Documents", "a", "setup.exe"))
    agg.add("deleted", os.path.join("Documents", "WindowsImageBackup", "x.vhdx"))
    clock.advance(11)
    w = agg.flush(clock())
    assert w["created"] == 32 and w["renamed"] == 1 and w["double_ext"] == 1 and w["note_like"] == 1
    assert w["exec_changed"] == 1 and w["backup_touch"] == 1 and w["deleted"] == 1 and w["dirs"] >= 3
    text = repr(w).lower()
    for secret in ("report", "decrypt", "windowsimagebackup", "setup.exe", "documents", "f1.docx"):
        assert secret not in text
    assert {e["ext"] for e in w["exts"]} <= {"docx", "locked", "txt", "exe"}


def test_quiet_window_sends_nothing_and_resets():
    clock = Clock()
    agg = fw.Aggregator(clock=clock)
    clock.advance(11)
    assert agg.flush(clock()) is None
    burst(agg, 5)
    assert agg.flush(clock()) is None            # window not due yet
    clock.advance(11)
    assert agg.flush(clock())["created"] == 5 and agg.changes == 0


def test_repeated_writes_to_one_file_count_once():
    agg = fw.Aggregator()
    for _ in range(50):
        agg.add("modified", os.path.join("Documents", "thesis.docx"))
    agg.add("modified", os.path.join("Documents", "folder-event"))      # no extension: a folder, not a file
    assert agg.c["modified"] == 1


def test_excluded_folders_are_ignored_but_the_root_name_never_excludes():
    agg = fw.Aggregator(exclude=["secret-cache"])
    agg.add("created", os.path.join("Documents", "proj", "node_modules", "a", "x.js"))
    agg.add("created", os.path.join("Documents", "proj", ".git", "objects", "ab"))
    agg.add("created", os.path.join("Documents", "secret-cache", "x.bin"))
    agg.add("created", os.path.join("build", "ok", "x.txt"))             # watched root literally called "build"
    assert agg.c["created"] == 1


def test_memory_is_bounded_under_a_flood():
    agg = fw.Aggregator()
    t = time.perf_counter()
    for i in range(150_000):
        agg.add("created", os.path.join("Documents", f"dir{i}", f"f{i}.ext{i % 500}"))
    assert time.perf_counter() - t < 20.0      # measured 2.6 s here and 5.8 s on a busy Windows laptop; only a runaway (quadratic) loop gets near 20 s
    assert len(agg.dirs) <= fw.MAX_DIRS and len(agg.exts) <= fw.MAX_EXT_KEYS
    w = agg.flush(agg.start + 11)
    assert w["dirs"] >= fw.MAX_DIRS and len(w["exts"]) <= 8 and w["created"] == 150_000


def test_note_name_patterns_are_not_fooled_by_ordinary_files():
    agg = fw.Aggregator()
    for n in ("README.md", "readme.txt", "recovery-plan.docx", "restore_points.csv", "help.txt", "notes.txt"):
        agg.add("created", os.path.join("Documents", n))
    assert agg.c["note_like"] == 0
    for n in ("HOW_TO_DECRYPT_FILES.txt", "!!!READ_ME_RESTORE_FILES!!!.html", "_readme_instructions.txt", "Your files are encrypted.txt"):
        agg.add("created", os.path.join("Documents", n))
    assert agg.c["note_like"] == 4


# ---- scoring ----------------------------------------------------------------------------------------

def test_classic_ransomware_pattern_is_high_confidence():
    ws = [at(i, renamed=250, modified=50, dirs=40, double_ext=240, note_like=6, exts=[{"ext": "locked", "n": 240}]) for i in range(3)]
    r = assess(ws)
    ids = {s["id"] for s in r["signals"]}
    assert r["confidence"] == "high" and r["severity"] == "critical"
    assert {"heavy_changes", "mass_rename", "double_ext", "note_files", "unfamiliar_ext_files", "spread_dirs"} <= ids


def test_slow_ransomware_with_a_new_extension_is_still_flagged():
    ws = [at(0, renamed=30, double_ext=30, dirs=6, exts=[{"ext": "enc", "n": 30}]), at(1, renamed=30, double_ext=30, dirs=6, exts=[{"ext": "enc", "n": 30}])]
    r = assess(ws)
    assert r and r["confidence"] in ("medium", "high") and any(s["id"] == "unfamiliar_ext_files" for s in r["signals"])


def test_unzip_of_a_big_archive_is_not_ransomware():
    ws = [at(i, created=900, dirs=60, exts=[{"ext": "jpg", "n": 600}, {"ext": "txt", "n": 300}]) for i in range(2)]
    r = assess(ws)
    assert r is None or r["confidence"] == "low"
    if r:
        assert any(s["id"] == "bulk_create_damper" for s in r["signals"])


def test_photo_import_and_build_outputs_stay_quiet():
    ws = [at(i, created=400, dirs=4, exts=[{"ext": "cr2", "n": 400}]) for i in range(2)]
    r = assess(ws)
    assert r is None or r["severity"] == "low"


def test_backup_software_catching_up_is_dampened():
    ws = [at(i, created=800, modified=100, dirs=30, exts=[{"ext": "pdf", "n": 400}],
             writers=[{"proc": "backup.exe", "mb": 900, "loc": "program_files", "sig": "signed"}]) for i in range(2)]
    r = assess(ws)
    assert r is None or r["confidence"] == "low"


def test_unsigned_program_in_downloads_doing_the_writing_raises_the_score():
    base = [at(i, renamed=150, modified=300, dirs=20) for i in range(2)]
    plain = assess(base)
    risky = assess([dict(w, writers=[{"proc": "x.exe", "mb": 800, "loc": "downloads", "sig": "unsigned"}]) for w in base])
    assert risky["score"] >= plain["score"] + 2 and any(s["id"] == "writer_risky" for s in risky["signals"])


def test_os_dropping_file_events_is_itself_evidence():
    r = assess([at(0, created=200, dropped=5000, overflow=True), at(1, modified=200, overflow=True, dropped=3000)])
    assert r and any(s["id"] == "overflow" for s in r["signals"])


def test_backup_destruction_and_programs_changed_add_up():
    r = assess([at(0, deleted=250, backup_touch=40, exec_changed=60, dirs=20, modified=100)])
    ids = {s["id"] for s in r["signals"]}
    assert {"mass_delete", "backup_touch", "exec_changed"} <= ids and r["confidence"] in ("medium", "high")


def test_quiet_laptop_scores_nothing():
    assert assess([at(i, created=3, modified=12, dirs=2) for i in range(6)]) is None
    assert assess([]) is None


def test_old_windows_are_not_evidence_and_late_arrival_is_still_judged():
    storm = [at(i, renamed=250, double_ext=240, dirs=40, exts=[{"ext": "locked", "n": 240}], note_like=5) for i in range(3)]
    late = assess(storm, now=T0 + 400)                     # ingested ~6 min after it happened
    assert late and late["confidence"] == "high"
    assert assess(storm, now=T0 + 5000) is None            # an hour old: history, not a live signal


def test_unfamiliar_extension_needs_to_be_unfamiliar():
    cat = rw.load_catalog()
    assert "docx" in cat["_common"] and "locked" not in cat["_common"] and "wncry" not in cat["_common"]
    r = assess([at(0, created=60, dirs=3, exts=[{"ext": "pdf", "n": 60}])])
    assert r is None


def test_describe_never_claims_a_verdict():
    r = assess([at(i, renamed=250, double_ext=240, dirs=40, exts=[{"ext": "locked", "n": 240}], note_like=5) for i in range(3)])
    d = rw.describe(r)
    blob = (d["title"] + d["summary"]).lower()
    assert "possible" in blob and "not proof" in blob
    assert any("renamed" in s["text"] for s in d["signals"]) and d["benign"] and len(d["steps"]) >= 4


# ---- real folders, no mocks: the polling backend ----------------------------------------------------

def make_files(root, n, ext="docx", folders=5):
    for i in range(n):
        d = root / f"proj{i % folders}"
        d.mkdir(exist_ok=True)
        (d / f"file{i}.{ext}").write_text("x" * 10)


@pytest.fixture
def watched(tmp_path):
    root = tmp_path / "Documents"
    root.mkdir()
    clock = Clock()
    w = fw.FileWatcher([str(root)], backend=fw.PollingBackend([str(root)]), clock=clock, io_reader=lambda: {})
    return root, clock, w


def run_window(w, clock):
    clock.advance(11)
    w.tick()


def test_polling_watcher_sees_a_synthetic_mass_rename_with_notes(watched):
    root, clock, w = watched
    make_files(root, 300)
    w.start()
    clock.advance(11)
    w.tick()
    w.pending.clear()
    for p in sorted(root.rglob("*.docx")):                       # the rename-with-new-extension pattern, on empty files
        os.rename(p, str(p) + ".locked")
    for d in root.iterdir():
        (d / "HOW_TO_DECRYPT_FILES.txt").write_text("note")
    run_window(w, clock)
    wins = w.peek()
    assert len(wins) == 1
    x = wins[0]
    assert x["renamed"] == 300 and x["double_ext"] == 300 and x["note_like"] == 5 and x["dirs"] >= 5
    r = rw.assess(wins, clock() + 5, parse)
    assert r["confidence"] == "high"
    assert "locked" not in repr(wins[0]["start"]) and all(os.path.basename(str(root)) not in repr(v) for v in wins[0].values() if isinstance(v, str))


def test_polling_watcher_ignores_a_big_benign_extract(watched):
    root, clock, w = watched
    w.start()
    make_files(root, 600, ext="jpg", folders=40)
    run_window(w, clock)
    r = rw.assess(w.peek(), clock() + 5, parse)
    assert r is None or r["confidence"] == "low"


def test_polling_watcher_sees_deletes_and_modifies(watched):
    root, clock, w = watched
    make_files(root, 20)
    w.start()
    files = sorted(root.rglob("*.docx"))
    for p in files[:10]:
        p.unlink()
    for p in files[10:]:
        p.write_text("changed content that is longer")
    run_window(w, clock)
    x = w.peek()[0]
    assert x["deleted"] == 10 and x["modified"] == 10 and x["created"] == 0


def test_unsent_windows_survive_an_outage_in_order_and_are_bounded(watched):
    root, clock, w = watched
    w.start()
    for i in range(5):
        make_files(root, 3, ext=f"e{i}")
        for p in root.rglob("*.e*"):
            pass
        run_window(w, clock)
    assert len(w.peek(100)) == 5 and [x["start"] for x in w.peek(100)] == sorted(x["start"] for x in w.peek(100))
    first = w.peek(2)
    w.ack(2)
    assert len(w.peek(100)) == 3 and w.peek(1)[0]["start"] > first[1]["start"]
    for _ in range(fw.MAX_UNSENT + 20):
        w.pending.append(dict(first[0]))
    assert len(w.pending) == fw.MAX_UNSENT


def test_writers_are_attributed_during_a_burst_only(watched):
    root, clock, w = watched
    snaps = iter([{1: ("quiet.exe", "", 0), 2: ("miner.exe", r"D:\work\Downloads\miner.exe", 0)},
                  {1: ("quiet.exe", "", 100), 2: ("miner.exe", r"D:\work\Downloads\miner.exe", 800_000_000)}])
    w.io_reader = lambda: next(snaps)
    w.classify = lambda exe: ("downloads", "unsigned")
    w.start()
    make_files(root, 100, folders=20)
    run_window(w, clock)
    x = w.peek()[0]
    assert x["writers"] == [{"proc": "miner.exe", "mb": 800.0, "loc": "downloads", "sig": "unsigned"}]


def test_a_failing_io_reader_never_breaks_watching(watched):
    root, clock, w = watched
    w.io_reader = lambda: (_ for _ in ()).throw(OSError("denied"))
    w.start()
    make_files(root, 100, folders=20)
    run_window(w, clock)
    assert w.peek()[0]["created"] >= 100 and "writers" not in w.peek()[0] or w.peek()[0].get("writers") == []


def test_stop_forgets_everything(watched):
    root, clock, w = watched
    w.start()
    make_files(root, 10)
    run_window(w, clock)
    assert w.peek()
    w.stop()
    assert w.peek() == [] and not w.running


def test_config_defaults_and_overrides(tmp_path):
    home = tmp_path / "home"
    (home / "Documents").mkdir(parents=True)
    (home / "Downloads").mkdir()
    assert sorted(os.path.basename(r) for r in fw.load_config(tmp_path / "none.json", home)["roots"]) == ["Documents", "Downloads"]
    extra = tmp_path / "work"
    extra.mkdir()
    cfg = tmp_path / "c.json"
    cfg.write_text('{"roots": ["%s", "/does/not/exist"], "exclude": ["cache1"]}' % str(extra).replace("\\", "\\\\"))
    c = fw.load_config(cfg, home)
    assert c["roots"] == [str(extra)] and c["exclude"] == ["cache1"]
    cfg.write_text("{ not json")
    assert fw.load_config(cfg, home)["roots"]
    assert fw.load_config(tmp_path / "none.json", home)["enabled"] is True


@pytest.mark.skipif(sys.platform != "win32", reason="ReadDirectoryChangesW exists only on Windows; run this on the laptop")
def test_windows_backend_reports_real_events_in_a_temp_folder(tmp_path):
    root = tmp_path / "Documents"
    root.mkdir()
    w = fw.FileWatcher([str(root)], io_reader=lambda: {})
    assert w.start() and not w.polling                       # event-driven, not the polling fallback
    try:
        for i in range(120):
            (root / f"f{i}.docx").write_text("x")
        for i in range(120):
            os.rename(root / f"f{i}.docx", root / f"f{i}.docx.locked")
        (root / "HOW_TO_DECRYPT_FILES.txt").write_text("note")
        time.sleep(2.0)
        win = w.agg.flush(time.time() + 20, force=True)
    finally:
        w.stop()
    assert win and win["created"] >= 100 and win["renamed"] >= 100 and win["double_ext"] >= 100 and win["note_like"] >= 1
    assert "locked" in {e["ext"] for e in win["exts"]}
