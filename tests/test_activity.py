"""
Activity awareness: classifier, attribution, storage, consent, API, sampler privacy, monitor integration.
Additive (no frozen test or file edited here). Run: PYTHONPATH=src:. python -m pytest tests/test_activity.py
"""
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import time

from fastapi.testclient import TestClient
import psutil
import pytest

from telemetry import activity, activity_sampler, activity_store as store, advisor, monitor
from telemetry.activity_api import SampleIn
from telemetry.server import create_app
from tests.test_advisor_monitor import MEM, NOW, fake_triage, make_db

CAT = activity.load_catalog()
KEY = "unit-test-key"
H = {"x-api-key": KEY}
GB = 1024.0


def app(name, procs=1, mem_gb=0.0, cpu=0.0, risk="ok"):
    return {"app": name, "procs": procs, "mem_mb": mem_gb * GB, "cpu_pct": cpu, "risk": risk}


def snap(apps, fg=None, idle=5.0, total_gb=16.0):
    return {"mem_total_mb": total_gb * GB, "idle_s": idle, "fg_app": fg, "apps": apps}


# ======================================================================= catalog

@pytest.mark.parametrize("name,expected", [
    ("chrome.exe", "chrome"), ("Chrome.EXE", "chrome"), ("Code.exe", "vscode"),
    ("Valorant-Win64-Shipping.exe", "unreal_game"), ("SomeNewGame-Win64-Shipping.exe", "unreal_game"),
    ("FC25.exe", "fifa"), ("Antigravity IDE.exe", "antigravity"), ("claude.exe", "aichat"), ("vmmemWSL", "wsl"), ("MsMpEng.exe", "defender"), ("python.exe", "scripts"),
    ("totally-new-tool.exe", "?totally-new-tool.exe"), ("", "?unnamed"), (None, "?unnamed"), (123, "?unnamed"),
])
def test_resolve_name(name, expected):
    assert CAT.resolve_name(name) == expected


def test_names_are_sanitised_no_paths_or_control_chars():
    r = CAT.resolve_name("..\\..\\Windows\\evil\x00.exe")
    assert "\\" not in r and "/" not in r and "\x00" not in r and ":" not in r
    assert len(CAT.resolve_name("a" * 500)) <= 65


def test_unknown_program_info_is_safe():
    assert CAT.info("?foo.exe") == {"id": "?foo.exe", "label": "foo.exe", "kind": "unknown"}
    assert CAT.info("chrome")["kind"] == "browser"
    assert CAT.info("_other")["kind"] == "other"
    assert CAT.info("")["kind"] == "unknown"


def test_catalog_is_internally_consistent():
    assert all(a["kind"] in CAT.kinds for a in CAT.apps.values())
    assert all(k.get("cause") in ("user", "os", "app", "unknown") for k in CAT.kinds.values())


# ======================================================================= aggregation

def procs(name, n, mem_mb, cpu, first_pid=100):
    return [{"pid": first_pid + i, "name": name, "mem_mb": mem_mb, "cpu_pct": cpu} for i in range(n)]


def test_aggregate_groups_a_browser_into_one_family():
    out = activity.aggregate(procs("chrome.exe", 34, 150, 2) + procs("Code.exe", 3, 400, 5, 500), CAT, ncores=4)
    by = {a["app"]: a for a in out}
    assert by["chrome"]["procs"] == 34 and by["chrome"]["mem_mb"] == 34 * 150
    assert by["chrome"]["cpu_pct"] == pytest.approx(34 * 2 / 4)       # whole-machine %, not per-core
    assert by["vscode"]["procs"] == 3


def test_aggregate_folds_the_tail_and_conserves_totals():
    many = [p for i in range(30) for p in procs(f"tool{i}.exe", 1, 10 + i, 0.5, 1000 + i)]
    out = activity.aggregate(many, CAT, ncores=2, limit=12)
    assert len(out) == 13 and out[-1]["app"] == "_other"
    assert sum(a["mem_mb"] for a in out) == pytest.approx(sum(p["mem_mb"] for p in many), abs=0.5)
    assert sum(a["procs"] for a in out) == 30


def test_aggregate_clamps_cpu_and_survives_bad_values():
    out = activity.aggregate(procs("x.exe", 1, 10, 900) + [{"pid": 1, "name": "y.exe", "mem_mb": None, "cpu_pct": -5}], CAT, ncores=1)
    assert all(0 <= a["cpu_pct"] <= 100 and a["mem_mb"] >= 0 for a in out)


def test_risk_is_checked_only_for_the_kept_families_biggest_process():
    asked = []
    activity.aggregate(procs("a.exe", 3, 50, 0, 10) + [{"pid": 99, "name": "a.exe", "mem_mb": 500, "cpu_pct": 0}],
                       CAT, risk_of=lambda pid: asked.append(pid) or "suspect")
    assert asked == [99]


def test_risk_check_failure_is_not_a_flag():
    def boom(_pid):
        raise PermissionError
    assert activity.aggregate(procs("a.exe", 1, 50, 5), CAT, risk_of=boom)[0]["risk"] == "ok"


# ======================================================================= classification

CASES = [
    ("gaming", snap([app("unreal_game", 2, 4.2, 30), app("chrome", 12, 2.0, 3), app("discord", 5, 0.8, 1)], fg="unreal_game")),
    ("browser", snap([app("chrome", 34, 5.1, 12), app("vscode", 1, 0.3, 1)], fg="chrome")),
    ("coding", snap([app("vscode", 6, 1.5, 8), app("langserver", 1, 1.2, 5), app("chrome", 8, 1.0, 1)], fg="vscode")),
    ("video_call", snap([app("zoom", 4, 0.9, 22), app("chrome", 10, 1.5, 2)], fg="zoom")),
    ("creative", snap([app("blender", 1, 6.0, 70)], fg="blender")),
    ("vm", snap([app("wsl", 1, 7.5, 6), app("chrome", 5, 0.7, 1)], fg="windowsterminal")),
]


@pytest.mark.parametrize("expected,s", CASES)
def test_classify_known_workloads(expected, s):
    v = activity.classify(s, CAT)
    assert v["activity"] == expected and v["confidence"] in ("high", "medium")
    assert v["label"] and v["user_present"] is True


def test_game_launcher_alone_is_not_gaming():
    v = activity.classify(snap([app("steam", 8, 0.6, 1), app("chrome", 3, 0.4, 1)], fg="steam"), CAT)
    assert v["activity"] != "gaming"


def test_gaming_beats_a_bigger_browser_when_game_runs():
    v = activity.classify(snap([app("chrome", 40, 6.0, 5), app("unreal_game", 1, 3.0, 40)], fg="chrome"), CAT)
    assert v["activity"] == "gaming"


def test_watching_video_with_no_input_is_media_not_away():
    v = activity.classify(snap([app("vlc", 1, 0.4, 14)], fg="vlc", idle=1500), CAT)
    assert v["activity"] == "media" and v["user_present"] is False


def test_long_idle_with_only_background_apps_is_away():
    v = activity.classify(snap([app("chrome", 20, 3.0, 1), app("onedrive", 1, 0.2, 0.5)], fg="chrome", idle=900), CAT)
    assert v["activity"] == "away" and v["confidence"] == "high"
    assert any("min" in r for r in v["reasons"])


def test_nothing_heavy_is_light_use():
    v = activity.classify(snap([app("winshell", 40, 1.0, 2)], fg="explorer"), CAT)
    assert v["activity"] == "light"


def test_missing_idle_and_foreground_do_not_crash():
    v = activity.classify({"mem_total_mb": 8192, "apps": [app("chrome", 5, 2.0, 3)]}, CAT)
    assert v["activity"] == "browser" and v["user_present"] is True
    assert activity.classify({"mem_total_mb": 0, "apps": []}, CAT)["activity"] == "light"


def test_secondary_activities_are_reported():
    v = activity.classify(snap([app("unreal_game", 1, 4.0, 35), app("chrome", 20, 4.0, 4), app("zoom", 3, 1.5, 12)], fg="unreal_game"), CAT)
    assert v["activity"] == "gaming" and {s["kind"] for s in v["secondary"]} >= {"browser"}


# ======================================================================= attribution

def test_ram_spike_from_games_and_browser_is_the_users_own_activity():
    r = activity.attribute(snap([app("unreal_game", 1, 4.2, 30), app("chrome", 34, 5.1, 6)], fg="unreal_game"), "mem", CAT)
    assert r["cause"] == "user" and [c["app"] for c in r["consumers"][:2]] == ["chrome", "unreal_game"]
    assert r["consumers"][0]["load_pct"] == pytest.approx(5.1 / 16 * 100, abs=0.1)


def test_cpu_spike_from_defender_and_update_is_windows():
    r = activity.attribute(snap([app("defender", 2, 0.3, 45), app("winupdate", 1, 0.2, 30)], idle=4000), "cpu", CAT)
    assert r["cause"] == "os"


def test_cloud_sync_is_a_regular_app():
    assert activity.attribute(snap([app("onedrive", 1, 0.4, 40)]), "cpu", CAT)["cause"] == "app"


def test_users_apps_left_running_while_away_are_apps_not_activity():
    r = activity.attribute(snap([app("chrome", 30, 6.0, 4)], idle=1200), "mem", CAT)
    assert r["cause"] == "app" and any("away" in x for x in r["reasons"])


def test_unrecognised_heavy_program_is_unknown_not_threat_by_default():
    r = activity.attribute(snap([app("?acme-sync.exe", 1, 3.0, 50)], fg="chrome"), "cpu", CAT)
    assert r["cause"] == "unknown" and r["consumers"][0]["label"] == "acme-sync.exe"


def test_unrecognised_program_from_temp_folder_is_a_threat():
    r = activity.attribute(snap([app("?svch0st.exe", 1, 2.5, 70, risk="suspect"), app("chrome", 5, 1.0, 2)], idle=30), "cpu", CAT)
    assert r["cause"] == "threat" and "temporary or Downloads" in r["reasons"][0]


def test_unrecognised_hog_while_user_is_long_away_is_a_threat_for_cpu():
    r = activity.attribute(snap([app("?miner.exe", 2, 0.8, 80)], idle=1800), "cpu", CAT)
    assert r["cause"] == "threat" and any("away" in x for x in r["reasons"])


def test_script_interpreters_are_never_explained_as_normal_use():
    r = activity.attribute(snap([app("scripts", 2, 1.0, 60), app("vscode", 3, 0.5, 4)], fg="vscode"), "cpu", CAT)
    assert r["cause"] == "unknown"


def test_catalogued_program_in_downloads_is_flagged_but_not_called_a_threat():
    r = activity.attribute(snap([app("vlc", 1, 0.5, 30, risk="suspect")], fg="vlc"), "cpu", CAT)
    assert r["cause"] == "user" and r["consumers"][0]["risk"] == "suspect"
    assert any("Downloads" in x for x in r["reasons"])


def test_a_long_job_you_left_running_is_not_called_a_threat():
    # e.g. a training script, or this platform's own analytics refresh, while you are away
    r = activity.attribute(snap([app("scripts", 2, 1.0, 85)], idle=3000), "cpu", CAT)
    assert r["cause"] == "unknown"


def test_an_interpreter_run_from_temp_is_a_threat():
    r = activity.attribute(snap([app("scripts", 1, 0.5, 60, risk="suspect")], idle=30), "cpu", CAT)
    assert r["cause"] == "threat"


def test_not_enough_signal_returns_no_cause():
    assert activity.attribute(snap([app("chrome", 1, 0.05, 0.1)]), "mem", CAT)["cause"] is None
    assert activity.attribute(snap([]), "cpu", CAT)["cause"] is None
    assert activity.attribute({"mem_total_mb": 0, "apps": [app("chrome", 3, 1, 1)]}, "mem", CAT)["cause"] is None


def test_other_bucket_never_counts_as_a_cause():
    r = activity.attribute(snap([app("_other", 120, 3.0, 20), app("vscode", 3, 1.0, 5)], fg="vscode"), "mem", CAT)
    assert all(c["app"] != "_other" for c in r["consumers"]) and r["cause"] == "user"


def test_tips_are_specific_and_deduplicated():
    r = activity.attribute(snap([app("chrome", 34, 5.1, 6), app("edge", 9, 1.0, 1), app("unreal_game", 1, 4.0, 30)], fg="unreal_game"), "mem", CAT)
    tips = activity.tips_for(r["consumers"])
    assert len(tips) <= 3 and len(set(tips)) == len(tips)
    assert any("34 processes" in t and "5.1 GB" in t for t in tips)
    assert sum("tabs" in t for t in tips) == 1                      # Chrome and Edge are one browser tip, not two


def test_describe_consumers_formats_memory_and_cpu():
    c = [{"label": "Chrome", "procs": 34, "mem_mb": 5222, "cpu_pct": 6.0}, {"label": "Steam", "procs": 1, "mem_mb": 300, "cpu_pct": 0.4}]
    assert activity.describe_consumers(c, "mem") == "Chrome (34 processes) 5.1 GB, Steam 300 MB"
    assert activity.describe_consumers(c, "cpu") == "Chrome (34 processes) 6% CPU, Steam 0% CPU"


# ======================================================================= storage + consent

@pytest.fixture
def cdb(tmp_path):
    return tmp_path / "ctx.db"


def test_consent_defaults_off_and_round_trips(cdb):
    assert store.get_consent(cdb, "d1")["accepted"] is False
    assert store.set_consent(cdb, "d1", True)["accepted"] is True
    assert store.get_consent(cdb, "d2")["accepted"] is False                   # per device
    assert store.set_consent(cdb, "d1", False)["accepted"] is False


def test_consent_to_an_older_notice_does_not_count(cdb):
    store.set_consent(cdb, "d1", True)
    with sqlite3.connect(cdb) as c:
        c.execute("UPDATE activity_consent SET version = version - 1")
    r = store.get_consent(cdb, "d1")
    assert r["accepted"] is False and r["needs_update"] is True


def test_window_snapshot_averages_over_ticks_so_a_burst_is_not_steady_load(cdb):
    for i in range(4):
        apps = [app("chrome", 10, 2.0, 5)] + ([app("blender", 1, 8.0, 90)] if i == 0 else [])
        store.save_snapshot(cdb, "d", snap(apps, fg="chrome"), now=NOW - timedelta(seconds=60 - 15 * i))
    w = store.window_snapshot(cdb, "d", NOW - timedelta(minutes=2), NOW)
    by = {a["app"]: a for a in w["apps"]}
    assert w["samples"] == 4 and by["blender"]["cpu_pct"] == pytest.approx(22.5) and by["chrome"]["procs"] == 10
    assert store.window_snapshot(cdb, "d", NOW + timedelta(hours=1), NOW + timedelta(hours=2)) is None


def test_old_records_are_purged_after_retention(cdb):
    store._saves["n"] = 0
    store.save_snapshot(cdb, "d", snap([app("chrome", 1, 1, 1)]), now=NOW - timedelta(days=activity.RETENTION_DAYS + 2))
    store._saves["n"] = 99
    store.save_snapshot(cdb, "d", snap([app("chrome", 1, 1, 1)]), now=NOW)       # every 100th save purges
    with sqlite3.connect(cdb) as c:
        assert c.execute("SELECT COUNT(*) FROM activity_samples").fetchone()[0] == 1
        assert c.execute("SELECT COUNT(*) FROM activity_apps").fetchone()[0] == 1


def test_timeline_merges_runs_and_splits_on_gaps(cdb):
    labels = [("vscode", 0), ("vscode", 15), ("chrome", 30), ("chrome", 45), ("chrome", 600)]
    for fg, t in labels:
        a = app(fg, 3, 3.0, 20)
        store.save_snapshot(cdb, "d", snap([a], fg=fg), now=NOW + timedelta(seconds=t))
    runs = store.timeline(cdb, "d", NOW - timedelta(minutes=1), NOW + timedelta(hours=1))
    assert [r["activity"] for r in runs] == ["coding", "browser", "browser"]


def test_delete_wipes_records_but_keeps_the_consent_decision(cdb):
    store.set_consent(cdb, "d", True)
    store.save_snapshot(cdb, "d", snap([app("chrome", 3, 1, 5)]), now=NOW)
    store.save_snapshot(cdb, "other", snap([app("chrome", 3, 1, 5)]), now=NOW)
    assert store.delete_device(cdb, "d") == {"samples": 1, "apps": 1}
    assert store.recent_rows(cdb, "d")["stored_samples"] == 0 and store.recent_rows(cdb, "other")["stored_samples"] == 1
    assert store.get_consent(cdb, "d")["accepted"] is True


def test_stored_columns_contain_nothing_that_could_hold_titles_urls_or_paths(cdb):
    store.connect(cdb).close()
    forbidden = ("title", "url", "cmd", "path", "arg", "file", "user", "host", "text", "key", "window", "ip")
    with sqlite3.connect(cdb) as c:
        for t in ("activity_samples", "activity_apps", "activity_consent"):
            cols = [r[1] for r in c.execute(f"PRAGMA table_info({t})")]
            assert not [x for x in cols if any(f in x for f in forbidden)], (t, cols)
    assert {r[1] for r in sqlite3.connect(cdb).execute("PRAGMA table_info(activity_apps)")} == \
        {"device_id", "ts", "app", "kind", "procs", "mem_mb", "cpu_pct", "risk"}


# ======================================================================= API

@pytest.fixture
def server(tmp_path):
    a = create_app(tmp_path, KEY)
    c = TestClient(a)
    peer = c.post("/api/admin/peers", json={"username": "u", "device_id": "dev-a"}, headers=H).json()["device_key"]
    return c, tmp_path / "telemetry_context.db", {"x-api-key": peer}


def body(device="dev-a", apps=None, **kw):
    return {"device_id": device, "mem_total_mb": 16384, "mem_used_pct": 71.5, "cpu_pct": 12.0, "idle_s": 4.0,
            "fg_app": "chrome", "apps": apps if apps is not None else [
                {"app": "chrome", "procs": 34, "mem_mb": 5222.4, "cpu_pct": 6.1, "risk": "ok"},
                {"app": "?acme.exe", "procs": 1, "mem_mb": 300.0, "cpu_pct": 0.4, "risk": "ok"}], **kw}


def allow(c, device="dev-a"):
    from telemetry.activity import NOTICE_VERSION
    r = c.put("/api/activity/consent", json={"device_id": device, "accepted": True, "version": NOTICE_VERSION}, headers=H)
    assert r.status_code == 200 and r.json()["accepted"] is True


def test_every_endpoint_requires_a_key(server):
    c, _, _ = server
    for method, path in [("get", "/api/activity/privacy"), ("get", "/api/activity/consent?device_id=dev-a"),
                         ("put", "/api/activity/consent"), ("post", "/api/activity/ingest"),
                         ("get", "/api/activity/now?device_id=dev-a"), ("get", "/api/activity/timeline?device_id=dev-a"),
                         ("get", "/api/activity/recent?device_id=dev-a"), ("delete", "/api/activity/data?device_id=dev-a")]:
        assert getattr(c, method)(path).status_code in (401, 422), path
        assert getattr(c, method)(path, headers={"x-api-key": "wrong"}).status_code in (401, 422), path


def test_notice_lists_what_is_and_is_not_collected(server):
    c, _, _ = server
    n = c.get("/api/activity/privacy", headers=H).json()
    assert n["version"] == activity.NOTICE_VERSION and len(n["collects"]) >= 3 and len(n["never"]) >= 3
    blob = json.dumps(n).lower()
    for must in ("window titles", "web addresses", "keystrokes", "command line", "delete"):
        assert must in blob


def test_nothing_is_stored_until_the_person_allows(server):
    c, ctx, _ = server
    r = c.post("/api/activity/ingest", json=body(), headers=H)
    assert r.status_code == 403 and r.json()["detail"] == "consent_required"
    with sqlite3.connect(ctx) as db:
        assert db.execute("SELECT COUNT(*) FROM activity_samples").fetchone()[0] == 0
    assert c.get("/api/activity/consent?device_id=dev-a", headers=H).json()["accepted"] is False


def test_allow_then_ingest_then_turn_off_stops_immediately(server):
    c, ctx, _ = server
    allow(c)
    assert c.post("/api/activity/ingest", json=body(), headers=H).json() == {"status": "ok", "activity": "browser"}
    now = c.get("/api/activity/now?device_id=dev-a", headers=H).json()
    assert now["activity"]["activity"] == "browser" and now["foreground"] == "Chrome"
    assert now["apps"][0]["label"] == "Chrome" and now["apps"][0]["procs"] == 34
    c.put("/api/activity/consent", json={"device_id": "dev-a", "accepted": False, "version": activity.NOTICE_VERSION}, headers=H)
    assert c.post("/api/activity/ingest", json=body(), headers=H).status_code == 403
    assert c.get("/api/activity/now?device_id=dev-a", headers=H).json()["activity"] is None   # stored rows are no longer used


def test_a_device_key_cannot_grant_consent_for_itself(server):
    c, _, peer = server
    r = c.put("/api/activity/consent", json={"device_id": "dev-a", "accepted": True, "version": activity.NOTICE_VERSION}, headers=peer)
    assert r.status_code == 401
    assert c.get("/api/activity/consent?device_id=dev-a", headers=peer).json()["accepted"] is False   # but it can ask


def test_a_device_key_works_only_for_its_own_device(server):
    c, _, peer = server
    allow(c, "dev-a"); allow(c, "dev-b")
    assert c.post("/api/activity/ingest", json=body("dev-a"), headers=peer).status_code == 200
    assert c.post("/api/activity/ingest", json=body("dev-b"), headers=peer).status_code in (401, 403)
    assert c.get("/api/activity/consent?device_id=dev-b", headers=peer).status_code in (401, 403)


def test_consenting_to_a_stale_notice_is_refused(server):
    c, _, _ = server
    r = c.put("/api/activity/consent", json={"device_id": "dev-a", "accepted": True, "version": 0}, headers=H)
    assert r.status_code == 409
    assert c.get("/api/activity/consent?device_id=dev-a", headers=H).json()["accepted"] is False


def test_server_rate_limits_a_flooding_sender(server):
    c, ctx, _ = server
    allow(c)
    assert c.post("/api/activity/ingest", json=body(), headers=H).status_code == 200
    assert c.post("/api/activity/ingest", json=body(), headers=H).status_code == 429
    with sqlite3.connect(ctx) as db:
        assert db.execute("SELECT COUNT(*) FROM activity_samples").fetchone()[0] == 1


@pytest.mark.parametrize("extra", [
    {"window_title": "Inbox - bank"}, {"url": "https://mail.example/inbox"}, {"cmdline": "chrome --flag"},
    {"username": "aviral"}, {"hostname": "LAPTOP"}, {"path": "C:\\Users\\a"},
])
def test_unexpected_fields_are_rejected_not_stored(server, extra):
    c, ctx, _ = server
    allow(c)
    assert c.post("/api/activity/ingest", json={**body(), **extra}, headers=H).status_code == 422
    bad_app = body(apps=[{"app": "chrome", "procs": 1, "mem_mb": 1, "cpu_pct": 1, **extra}])
    assert c.post("/api/activity/ingest", json=bad_app, headers=H).status_code == 422
    with sqlite3.connect(ctx) as db:
        assert db.execute("SELECT COUNT(*) FROM activity_samples").fetchone()[0] == 0


@pytest.mark.parametrize("bad_app", [
    "C:\\Users\\aviral\\Documents\\secret.exe", "../../etc/passwd", "'; DROP TABLE activity_samples;--",
    "<script>alert(1)</script>", "a" * 65, "", "evil\nname",
])
def test_hostile_program_names_are_rejected(server, bad_app):
    c, _, _ = server
    allow(c)
    r = c.post("/api/activity/ingest", json=body(apps=[{"app": bad_app, "procs": 1, "mem_mb": 1, "cpu_pct": 1}]), headers=H)
    assert r.status_code == 422


@pytest.mark.parametrize("mutate", [
    lambda b: b.update(apps=[{"app": "chrome", "procs": 1, "mem_mb": 1, "cpu_pct": 1}] * 21),   # too many
    lambda b: b.update(cpu_pct=101), lambda b: b.update(cpu_pct=-1), lambda b: b.update(mem_total_mb=0),
    lambda b: b.update(idle_s=-5), lambda b: b.update(device_id="../x"), lambda b: b.update(fg_app="C:\\x.exe"),
    lambda b: b["apps"][0].update(mem_mb=1e12), lambda b: b["apps"][0].update(procs=-1),
])
def test_out_of_range_values_are_rejected(server, mutate):
    c, _, _ = server
    allow(c)
    b = body()
    mutate(b)
    assert c.post("/api/activity/ingest", json=b, headers=H).status_code == 422


@pytest.mark.parametrize("token", ["NaN", "Infinity", "-Infinity"])
def test_nan_and_infinity_are_rejected(server, token):
    c, _, _ = server
    allow(c)
    raw = json.dumps(body()).replace('"cpu_pct": 12.0', f'"cpu_pct": {token}')
    assert c.post("/api/activity/ingest", content=raw, headers={**H, "content-type": "application/json"}).status_code == 422


def test_garbage_and_oversized_bodies_are_refused_and_errors_do_not_echo_input(server):
    c, _, _ = server
    allow(c)
    hdr = {**H, "content-type": "application/json"}
    assert c.post("/api/activity/ingest", content=b"{not json", headers=hdr).status_code == 422
    assert c.post("/api/activity/ingest", content=b"[1,2,3]", headers=hdr).status_code == 422
    assert c.post("/api/activity/ingest", content=b"x" * 40_000, headers=hdr).status_code == 413
    r = c.post("/api/activity/ingest", json=body(apps=[{"app": "SECRET-TITLE\\path", "procs": 1, "mem_mb": 1, "cpu_pct": 1}]), headers=H)
    assert r.status_code == 422 and "SECRET-TITLE" not in r.text


def test_server_decides_the_kind_a_client_cannot_relabel_itself(server):
    c, ctx, _ = server
    allow(c)
    r = c.post("/api/activity/ingest", json=body(apps=[{"app": "?miner.exe", "procs": 1, "mem_mb": 500, "cpu_pct": 60}], fg_app=None), headers=H)
    assert r.status_code == 200
    with sqlite3.connect(ctx) as db:
        assert db.execute("SELECT app, kind FROM activity_apps").fetchall() == [("?miner.exe", "unknown")]
    assert c.post("/api/activity/ingest", json=body(apps=[{"app": "chrome", "kind": "system", "procs": 1, "mem_mb": 1, "cpu_pct": 1}]), headers=H).status_code == 422


def test_recent_shows_exactly_what_is_stored_and_data_can_be_erased(server):
    c, ctx, _ = server
    allow(c)
    c.post("/api/activity/ingest", json=body(), headers=H)
    rec = c.get("/api/activity/recent?device_id=dev-a", headers=H).json()
    assert rec["stored_samples"] == 1 and rec["retention_days"] == activity.RETENTION_DAYS
    s = rec["samples"][0]
    assert set(s) == {"device_id", "ts", "activity", "confidence", "fg_app", "idle_s", "mem_total_mb", "mem_used_pct", "cpu_pct", "apps"}
    assert {a["app"] for a in s["apps"]} == {"chrome", "?acme.exe"}
    assert c.delete("/api/activity/data?device_id=dev-a", headers=H).json()["deleted"] == {"samples": 1, "apps": 2}
    assert c.get("/api/activity/recent?device_id=dev-a", headers=H).json()["stored_samples"] == 0


def test_timeline_endpoint_labels_runs(server):
    c, ctx, _ = server
    allow(c)
    c.post("/api/activity/ingest", json=body(), headers=H)
    t = c.get("/api/activity/timeline?device_id=dev-a&hours=2", headers=H).json()
    assert t["runs"][0]["activity"] == "browser" and t["runs"][0]["label"] == "Web browsing"
    assert c.get("/api/activity/timeline?device_id=dev-a&hours=99999", headers=H).status_code == 200   # clamped


def test_sample_model_matches_the_sampler_output():
    s = activity_sampler.ActivitySampler().sample()
    SampleIn.model_validate({**s, "device_id": "laptop-x"})


# ======================================================================= sampler: privacy by construction

FORBIDDEN = ("cmdline", "cwd", "environ", "open_files", "connections", "net_connections", "username",
             "terminal", "children", "threads", "memory_maps", "num_fds", "io_counters", "gids")


def test_sampler_code_references_no_sensitive_process_attributes():
    """Static guard against a future edit: no attribute access or psutil attr name from the forbidden set."""
    import ast
    for mod in (activity_sampler, activity):
        tree = ast.parse(Path(mod.__file__).read_text())
        used = {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)
                and not (n.attr == "environ" and getattr(n.value, "id", "") == "os")}   # os.environ = the API key, not a process's
        used |= {n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str)}
        assert not (used & set(FORBIDDEN)), (mod.__name__, used & set(FORBIDDEN))


def test_sampler_never_touches_command_lines_paths_files_or_connections(monkeypatch):
    def trap(name):
        def f(self, *a, **k):
            raise AssertionError(f"sampler called Process.{name}()")
        return f
    for n in FORBIDDEN:
        # On Linux psutil's own Process.name() reads cmdline in memory to expand 15-char names; on Windows it doesn't.
        if n == "cmdline" and sys.platform != "win32":
            continue
        if hasattr(psutil.Process, n):
            monkeypatch.setattr(psutil.Process, n, trap(n))
    s = activity_sampler.ActivitySampler().sample()          # exe() is allowed: only to derive a folder class
    assert s["apps"] and set(s) == {"mem_total_mb", "mem_used_pct", "cpu_pct", "idle_s", "fg_app", "apps"}
    assert all(set(a) == {"app", "procs", "mem_mb", "cpu_pct", "risk"} for a in s["apps"])
    blob = json.dumps(s)
    assert "/" not in blob.replace("\\/", "") or all("/" not in a["app"] for a in s["apps"])   # no path separators in names


def test_sampler_reports_a_real_memory_hog_and_flags_a_program_run_from_tmp(tmp_path):
    exe = Path("/tmp") / f"tp_test_miner_{os.getpid()}"
    shutil.copy(sys.executable, exe)
    exe.chmod(0o755)
    # lives well past the sample (killed in finally): on a busy Windows laptop prime()+sample() can take >6 s,
    # and a hog that already exited reads as risk "ok" because its exe path can no longer be looked up
    code = "import time\nb=bytearray(220*1024*1024)\nt=time.time()\nwhile time.time()-t<60: sum(range(20000))"
    p = subprocess.Popen([str(exe), "-c", code], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        time.sleep(1.5)
        sm = activity_sampler.ActivitySampler()
        sm.prime()
        time.sleep(2.0)
        hog = next(a for a in sm.sample()["apps"] if a["app"] == "?" + exe.name)
        assert hog["mem_mb"] >= 200 and hog["cpu_pct"] > 0 and hog["risk"] == "suspect"
    finally:
        p.kill()
        p.wait()
        exe.unlink(missing_ok=True)


def test_sampler_excludes_nothing_it_cannot_read_and_survives_access_denied():
    class Denied:
        def __init__(self, i): self.info = {"pid": i, "name": "locked.exe" if i else None, "memory_info": None, "cpu_percent": None}
    class FakePs:
        def process_iter(self, attrs=None): return [Denied(0), Denied(1)]
        def virtual_memory(self): return type("V", (), {"total": 8 * 1024**3, "percent": 50.0})()
        def cpu_count(self, logical=True): return 4
        def cpu_percent(self, interval=None): return 5.0
    s = activity_sampler.ActivitySampler(ps=FakePs(), context=type("C", (), {"collect": lambda self: {}})()).sample()
    assert s["apps"] == [] and s["fg_app"] is None and s["idle_s"] is None


# ======================================================================= sampler: consent loop

class Resp:
    def __init__(self, code, data=None): self.status_code, self._d = code, data or {}
    def json(self): return self._d


class FakeHttp:
    def __init__(self, consent):
        self.consent, self.posts, self.gets = consent, [], 0
    def get(self, url, **k):
        self.gets += 1
        c = self.consent() if callable(self.consent) else self.consent
        return Resp(200, {"accepted": c}) if c is not None else Resp(500)
    def post(self, url, json=None, **k):
        self.posts.append(json)
        return Resp(200)


class CountingSampler:
    def __init__(self): self.samples = self.primes = 0
    def prime(self): self.primes += 1
    def sample(self):
        self.samples += 1
        return {"mem_total_mb": 1.0, "mem_used_pct": 1.0, "cpu_pct": 1.0, "idle_s": None, "fg_app": None, "apps": []}


def test_sampler_reads_no_processes_while_consent_is_off_or_unknown():
    for consent in (False, None):
        sm, http = CountingSampler(), FakeHttp(consent)
        for _ in range(3):
            activity_sampler.run("http://s", "k", "d", sampler=sm, http=http, once=True, sleep=lambda s: None)
        assert sm.samples == 0 and sm.primes == 0 and http.posts == []


def test_sampler_starts_on_allow_and_stops_on_turn_off():
    answers = iter([False, True, True, False, True])        # off, ON, on, OFF, ON again

    class Scripted(FakeHttp):
        def get(self, url, **k):
            try:
                return Resp(200, {"accepted": next(answers)})
            except StopIteration:
                raise KeyboardInterrupt
    sm, http = CountingSampler(), Scripted(False)
    with pytest.raises(KeyboardInterrupt):
        activity_sampler.run("http://s", "k", "d", sampler=sm, http=http, sleep=lambda s: None)
    assert sm.primes == 2 and sm.samples == 3 and len(http.posts) == 3     # nothing read while off
    assert all(p["device_id"] == "d" for p in http.posts)


def test_sampler_stops_if_server_says_consent_withdrawn_mid_cycle():
    class Withdrawn(FakeHttp):
        def post(self, url, json=None, **k): return Resp(403)
    sm = CountingSampler()
    assert activity_sampler.run("http://s", "k", "d", sampler=sm, http=Withdrawn(True), once=True, sleep=lambda s: None) == 0


def test_sampler_never_logs_the_api_key(caplog):
    caplog.set_level("DEBUG")
    activity_sampler.run("http://s", "SECRET-KEY-123", "d", sampler=CountingSampler(), http=FakeHttp(True), once=True, sleep=lambda s: None)
    assert "SECRET-KEY-123" not in caplog.text


# ======================================================================= monitor integration

def seed_activity(ctx, device="laptop", apps=None, fg="chrome", idle=5.0, n=8, end=NOW):
    store.set_consent(ctx, device, True)
    for i in range(n):
        store.save_snapshot(ctx, device, snap(apps, fg=fg, idle=idle), now=end - timedelta(seconds=15 * (n - 1 - i)))


@pytest.fixture
def dbs(tmp_path):
    return tmp_path / "t.db", tmp_path / "ctx.db"


def test_ram_spike_names_the_apps_and_what_you_were_doing(dbs):
    db, ctx = dbs
    make_db(db, [98] * 24)
    seed_activity(ctx, apps=[app("unreal_game", 1, 5.0, 40), app("chrome", 34, 5.1, 6)], fg="unreal_game")
    sent = []
    ev = monitor.tick(db, ctx, NOW, lambda t, b: sent.append(b), fake_triage("insufficient_context"))
    e = ev[0]
    assert e["cause"] == "user" and "You were gaming" in e["summary"] and "Chrome (34 processes)" in e["summary"]
    assert any("frame rate" in s for s in e["steps"]) and any("34 processes" in s for s in e["steps"])
    assert "Chrome" in sent[0]


def test_without_consent_the_alert_stays_honest_and_asks_for_it(dbs):
    db, ctx = dbs
    make_db(db, [98] * 24)
    e = monitor.tick(db, ctx, NOW, lambda t, b: None, fake_triage("insufficient_context"))[0]
    assert e["cause"] == "unknown" and any("Activity awareness" in s for s in e["steps"])


def test_data_that_exists_but_consent_was_withdrawn_is_not_used(dbs):
    db, ctx = dbs
    make_db(db, [98] * 24)
    seed_activity(ctx, apps=[app("chrome", 34, 6.0, 6)])
    store.set_consent(ctx, "laptop", False)
    assert monitor.tick(db, ctx, NOW, lambda t, b: None, fake_triage("insufficient_context"))[0]["cause"] == "unknown"


def test_an_open_unexplained_alert_upgrades_when_activity_data_arrives(dbs):
    db, ctx = dbs
    make_db(db, [98] * 24)
    monitor.tick(db, ctx, NOW, lambda t, b: None, fake_triage("insufficient_context"))
    seed_activity(ctx, apps=[app("chrome", 34, 6.0, 6)], end=NOW + timedelta(seconds=30))
    db2 = db.with_name("t2.db")
    make_db(db2, [98] * 24, end=NOW + timedelta(seconds=30))
    monitor.tick(db2, ctx, NOW + timedelta(seconds=30), lambda t, b: None, fake_triage("insufficient_context"))
    with sqlite3.connect(ctx) as c:
        assert c.execute("SELECT cause, verdict FROM advisories").fetchone() == ("app" if False else "user", "activity_user")


def test_a_real_triage_verdict_is_not_overridden_by_activity(dbs):
    db, ctx = dbs
    make_db(db, [98] * 24)
    seed_activity(ctx, apps=[app("chrome", 34, 6.0, 6)])
    assert monitor.tick(db, ctx, NOW, lambda t, b: None, fake_triage("unexplained_threat"))[0]["cause"] == "threat"


def test_unrecognised_temp_program_hogging_cpu_raises_a_security_warning(dbs):
    db, ctx = dbs
    make_db(db, [99] * 24, key="cpu.percent_total")
    seed_activity(ctx, apps=[app("?svch0st.exe", 1, 1.0, 85, risk="suspect")], fg=None, idle=30)
    e = monitor.tick(db, ctx, NOW, lambda t, b: None, fake_triage("insufficient_context"))[0]
    assert e["cause"] == "threat" and "malware" in e["summary"] and "svch0st.exe" in e["summary"]


def test_swap_and_heat_alerts_use_activity_too(dbs):
    db, ctx = dbs
    make_db(db, [95] * 24, key="swap.percent")
    seed_activity(ctx, apps=[app("wsl", 1, 9.0, 3)], fg="windowsterminal")
    e = monitor.tick(db, ctx, NOW, lambda t, b: None, fake_triage("insufficient_context"))[0]
    assert e["cause"] == "user" and any("wsl --shutdown" in s for s in e["steps"])


def test_disk_and_battery_alerts_ignore_activity(dbs):
    db, ctx = dbs
    make_db(db, [97] * 3, key="disk.usage_percent_max")
    seed_activity(ctx, apps=[app("chrome", 34, 6.0, 6)])
    e = monitor.tick(db, ctx, NOW, lambda t, b: None, fake_triage("insufficient_context"))[0]
    assert e["cause"] == "static"


def test_too_few_samples_is_not_enough_to_blame_anyone(dbs):
    db, ctx = dbs
    make_db(db, [98] * 24)
    seed_activity(ctx, apps=[app("chrome", 34, 6.0, 6)], n=2)
    assert monitor.tick(db, ctx, NOW, lambda t, b: None, fake_triage("insufficient_context"))[0]["cause"] == "unknown"


def test_advisories_api_returns_activity_and_consumers(tmp_path):
    from fastapi import FastAPI
    from tests.test_monitor_api_and_server_fixes import api, live_db
    db, ctx = live_db(tmp_path, [98] * 24)
    now = datetime.now(timezone.utc)
    seed_activity(ctx, device="laptop", apps=[app("unreal_game", 1, 5.0, 40), app("chrome", 34, 5.1, 6)], fg="unreal_game", end=now)
    monitor.tick(db, ctx, notify=lambda *_: None)
    rows = api(ctx).get("/api/advisories", headers={"x-api-key": "unit-test-key"}).json()
    r = rows[0]
    assert r["cause"] == "user" and r["activity"]["activity"] == "gaming" and r["consumers"][0]["label"] == "Chrome"
    assert r["consumers"][0]["procs"] == 34 and "You were gaming" in r["summary"]


# ======================================================================= advice relevance

def _consumers(apps, fg=None):
    return activity.attribute(snap(apps, fg=fg), "mem", CAT)["consumers"]


def test_a_browsing_spike_does_not_get_windows_housekeeping_advice():
    cons = _consumers([app("chrome", 34, 5.1, 14), app("vscode", 9, 1.4, 6), app("winshell", 40, 0.9, 2), app("discord", 5, 0.5, 1)], fg="chrome")
    tips = activity.tips_for(cons)
    assert tips and "34 processes" in tips[0]
    assert not any("housekeeping" in t for t in tips)       # the Windows shell is always there; it is not a cause
    assert not any("chat apps" in t for t in tips)            # Discord is under a quarter of Chrome's load: no tip for it


def test_windows_update_hogging_the_machine_still_gets_the_housekeeping_tip():
    cons = _consumers([app("winupdate", 3, 5.0, 60), app("chrome", 3, 0.4, 2)])
    assert any("housekeeping" in t for t in activity.tips_for(cons))


def test_tips_tolerate_consumers_without_a_load_figure():
    cons = [{"app": "chrome", "label": "Chrome", "kind": "browser", "procs": 3, "mem_mb": 500.0}]
    assert activity.tips_for(cons)


def test_specific_advice_replaces_the_catch_all_instead_of_repeating_it():
    from telemetry import advisor
    cons = _consumers([app("chrome", 34, 5.1, 14), app("vscode", 9, 1.4, 6)], fg="chrome")
    rule = advisor.RULES[0]
    steps = advisor.compose(rule, "warn", 95, "user", consumers=cons, activity={"activity": "browser"})["steps"]
    assert "34 processes" in steps[0]
    assert advisor.TIPS["mem.percent"][0] not in steps           # "close apps and browser tabs" would just repeat step 1
    assert any("Task Manager" in s for s in steps)                # but the generic diagnostic step is kept
    # without activity data nothing is dropped
    plain = advisor.compose(rule, "warn", 95, "unknown")["steps"]
    assert advisor.TIPS["mem.percent"][0] in plain


def test_temperature_keeps_its_vents_tip_even_with_specific_advice():
    from telemetry import advisor
    rule = next(r for r in advisor.RULES if r.key == "sys.temp_max_c")
    cons = activity.attribute(snap([app("unreal_game", 1, 4.0, 60)], fg="unreal_game"), "cpu", CAT)["consumers"]
    steps = advisor.compose(rule, "warn", 90, "user", consumers=cons, activity={"activity": "gaming"})["steps"]
    assert any("vents" in s for s in steps)


def test_reasons_read_as_sentences():
    v = activity.classify(snap([app("chrome", 34, 5.1, 14)], fg="chrome"), CAT)
    away = activity.classify(snap([app("vscode", 3, 0.5, 1)], idle=900), CAT)
    for r in v["reasons"] + away["reasons"]:
        assert r[0].isupper() and not r.endswith(".")        # the UI joins them with ". ", so no doubled full stops
    assert any(r.startswith("Web browsing programs are using") for r in v["reasons"])


# ======================================================================= conclusions must not outlive their data

def _open_user_advisory(dbs_):
    db, ctx = dbs_
    make_db(db, [98] * 24)
    seed_activity(ctx, apps=[app("unreal_game", 1, 5.0, 40), app("chrome", 34, 5.1, 6)], fg="unreal_game")
    assert monitor.tick(db, ctx, NOW, lambda t, b: None, fake_triage("insufficient_context"))[0]["cause"] == "user"
    return ctx


def _adv(ctx):
    with sqlite3.connect(ctx) as c:
        return c.execute("SELECT cause, verdict FROM advisories").fetchone()


def test_turning_activity_off_resets_alerts_that_were_explained_by_it(dbs):
    ctx = _open_user_advisory(dbs)
    assert _adv(ctx) == ("user", "activity_user")
    store.set_consent(ctx, "laptop", False)
    assert _adv(ctx) == ("unknown", None)


def test_deleting_activity_data_resets_alerts_that_were_explained_by_it(dbs):
    ctx = _open_user_advisory(dbs)
    store.delete_device(ctx, "laptop")
    assert _adv(ctx) == ("unknown", None)


def test_withdrawal_leaves_other_devices_and_triage_verdicts_alone(dbs):
    db, ctx = dbs
    make_db(db, [98] * 24)
    monitor.tick(db, ctx, NOW, lambda t, b: None, fake_triage("explained_user"))     # a real triage verdict, no activity data
    store.set_consent(ctx, "laptop", False)
    store.set_consent(ctx, "someone-else", False)
    assert _adv(ctx) == ("user", "explained_user")


def test_forgetting_conclusions_works_before_the_monitor_has_created_its_table(cdb):
    store.set_consent(cdb, "laptop", True)
    store.set_consent(cdb, "laptop", False)         # no advisories table yet: must not raise
    assert store.delete_device(cdb, "laptop") == {"samples": 0, "apps": 0}


def test_allowing_again_lets_the_alert_be_explained_again(dbs):
    ctx = _open_user_advisory(dbs)
    db = dbs[0]
    store.set_consent(ctx, "laptop", False)
    store.set_consent(ctx, "laptop", True)
    monitor.tick(db, ctx, NOW, lambda t, b: None, fake_triage("insufficient_context"))
    assert _adv(ctx) == ("user", "activity_user")


def test_the_page_is_served_with_no_cache_so_a_deploy_is_picked_up(tmp_path):
    from fastapi import FastAPI
    from telemetry.activity_api import create_activity_router
    index = tmp_path / "index.html"
    index.write_text("<!doctype html><script src=/assets/index-new.js></script>")
    api = FastAPI()
    api.include_router(create_activity_router(tmp_path / "ctx.db", auth_dep=lambda: None, ingest_dep=lambda: None,
                                              verify_ingest=lambda k, d: None, index_html=index))
    r = TestClient(api).get("/")
    assert r.status_code == 200 and "index-new.js" in r.text and r.headers["cache-control"] == "no-cache"
