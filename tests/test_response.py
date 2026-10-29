"""
Controlled response: policy, proposal, typed approval, single dispatch, result, audit, expiry, evidence sealing, and the agent-side limits.
There is no shell and no free-form command anywhere; these tests pin that down.
Run: PYTHONPATH=src:. python -m pytest tests/test_response.py
"""
from datetime import timedelta
import inspect
import sqlite3

from fastapi.testclient import TestClient
import pytest

from telemetry import incidents, response, response_agent, security, security_api, security_store as store
from telemetry.server import create_app
from tests.test_security_sampler import FakePs, P
from tests.test_security_v2 import H, KEY, NOW, at, ev, locker, snap

DEV = "dev-a"
TARGET = {"proc": "dropper.exe", "loc": "temp", "sig": "unsigned"}


@pytest.fixture
def db(tmp_path):
    p = tmp_path / "telemetry_context.db"
    store.set_consent(p, DEV, True, now=NOW)
    return p


def enable(db, **kw):
    pol = {"auto_preserve": True, "allow_terminate": True, "allow_scan": True}
    pol.update(kw)
    return response.set_policy(db, DEV, now=at(1), **pol)


def audit(db):
    with sqlite3.connect(db) as cx:
        return [r[0] for r in cx.execute("SELECT action FROM security_audit WHERE rule='response' ORDER BY id")]


# ----------------------------------------------------------------------- policy and proposals

def test_sensitive_actions_are_off_until_the_policy_turns_them_on(db):
    pol = response.get_policy(db, DEV)
    assert pol["auto_preserve_evidence"] is True and pol["allow_terminate_process"] is False and pol["allow_defender_scan"] is False
    with pytest.raises(PermissionError):
        response.propose(db, DEV, "terminate_process", TARGET, now=at(5))
    enable(db)
    r = response.propose(db, DEV, "terminate_process", TARGET, now=at(5))
    assert r["status"] == "proposed" and r["rollback"]["reversible"] is False and r["rollback"]["instead"] and r["does"] and r["never"]


def test_nothing_is_proposed_without_consent(db):
    enable(db)
    store.set_consent(db, DEV, False, now=at(2))
    with pytest.raises(PermissionError):
        response.propose(db, DEV, "defender_scan", now=at(5))


@pytest.mark.parametrize("target,why", [
    ({"proc": "lsass.exe", "loc": "temp", "sig": "unsigned"}, "protected"),
    ({"proc": "explorer.exe", "loc": "other", "sig": "unsigned"}, "protected"),
    ({"proc": "python.exe", "loc": "dev_root", "sig": "unsigned"}, "protected"),      # the sampler itself runs as python
    ({"proc": "tool.exe", "loc": "program_files", "sig": "signed"}, "signed"),
    ({"proc": "tool.exe", "loc": "system", "sig": "microsoft"}, "signed"),
    ({"proc": "a;b/c", "loc": "temp", "sig": "unsigned"}, "invalid"),
    ({"proc": "x.exe", "loc": "mars", "sig": "unsigned"}, "invalid"),
    ({}, "invalid")])
def test_protected_and_trusted_programs_can_never_be_targeted(db, target, why):
    enable(db)
    with pytest.raises(ValueError):
        response.propose(db, DEV, "terminate_process", target, now=at(5))


def test_unknown_actions_are_refused_and_an_incident_must_belong_to_the_device(db):
    enable(db)
    with pytest.raises(ValueError):
        response.propose(db, DEV, "format_disk", {})
    with pytest.raises(LookupError):
        response.propose(db, DEV, "defender_scan", incident_id=999, now=at(5))


def test_at_most_three_actions_can_be_pending(db):
    enable(db)
    for _ in range(3):
        response.propose(db, DEV, "defender_scan", now=at(5))
    with pytest.raises(OverflowError):
        response.propose(db, DEV, "defender_scan", now=at(6))


# ----------------------------------------------------------------------- approval, dispatch, result

def test_the_full_path_propose_approve_fetch_once_report_with_every_step_audited(db):
    enable(db)
    r = response.propose(db, DEV, "terminate_process", TARGET, now=at(5))
    assert response.fetch_tasks(db, DEV, now=at(6)) == []                                    # not approved: never handed out
    with pytest.raises(ValueError):
        response.decide(db, DEV, r["id"], "approve", confirm="yes", now=at(7))                  # the action name must be typed back
    a = response.decide(db, DEV, r["id"], "approve", confirm="terminate_process", now=at(8))
    assert a["status"] == "approved" and a["approved_by"]
    tasks = response.fetch_tasks(db, DEV, now=at(9))
    assert tasks == [{"id": r["id"], "action": "terminate_process", "target": TARGET, "expires": a["expires"]}]
    assert response.fetch_tasks(db, DEV, now=at(10)) == []                                   # handed out exactly once
    done = response.report(db, DEV, r["id"], True, "done", 2, now=at(20))
    assert done["status"] == "completed" and done["result"] == {"ok": True, "outcome": "done", "count": 2}
    with pytest.raises(ValueError):
        response.report(db, DEV, r["id"], True, "done", 1)                                    # a second report is refused
    assert audit(db) == ["policy:preserve=1,terminate=1,scan=1", "proposed:terminate_process", "approved:terminate_process", "dispatched:terminate_process", "completed:terminate_process"]


def test_turning_the_policy_off_after_approval_cancels_the_task_instead_of_running_it(db):
    enable(db)
    r = response.propose(db, DEV, "defender_scan", now=at(5))
    response.decide(db, DEV, r["id"], "approve", confirm="defender_scan", now=at(6))
    enable(db, allow_scan=False)
    assert response.fetch_tasks(db, DEV, now=at(7)) == []
    assert response.view(db, DEV, r["id"])["status"] == "cancelled"
    assert "cancelled_by_policy:defender_scan" in audit(db)


def test_a_withdrawn_consent_hands_out_nothing(db):
    enable(db)
    r = response.propose(db, DEV, "defender_scan", now=at(5))
    response.decide(db, DEV, r["id"], "approve", confirm="defender_scan", now=at(6))
    store.set_consent(db, DEV, False, now=at(7))
    assert response.fetch_tasks(db, DEV, now=at(8)) == []


def test_unapproved_proposals_expire_and_a_task_that_never_reports_is_marked_failed(db):
    enable(db)
    r1 = response.propose(db, DEV, "defender_scan", now=at(5))
    with sqlite3.connect(db) as cx:
        cx.row_factory = sqlite3.Row
        response.expire(cx, at(5) + response.TTL + timedelta(seconds=1))
        cx.commit()
    assert response.view(db, DEV, r1["id"])["status"] == "expired"
    r2 = response.propose(db, DEV, "defender_scan", now=at(2000))
    response.decide(db, DEV, r2["id"], "approve", confirm="defender_scan", now=at(2001))
    response.fetch_tasks(db, DEV, now=at(2002))
    with sqlite3.connect(db) as cx:
        cx.row_factory = sqlite3.Row
        response.expire(cx, at(2002) + response.DISPATCH_TIMEOUT + timedelta(seconds=1))
        cx.commit()
    v = response.view(db, DEV, r2["id"])
    assert v["status"] == "failed" and v["result"]["outcome"] == "no_report"


def test_reject_and_cancel_and_cross_device_isolation(db):
    store.set_consent(db, "dev-b", True, now=NOW)
    enable(db)
    r = response.propose(db, DEV, "defender_scan", now=at(5))
    with pytest.raises(LookupError):
        response.decide(db, "dev-b", r["id"], "approve", confirm="defender_scan")
    assert response.decide(db, DEV, r["id"], "reject", now=at(6))["status"] == "rejected"
    with pytest.raises(ValueError):
        response.decide(db, DEV, r["id"], "approve", confirm="defender_scan")                  # a rejected action cannot be revived
    assert response.view(db, "dev-b", r["id"]) is None and response.fetch_tasks(db, "dev-b") == []
    with pytest.raises(LookupError):
        response.report(db, "dev-b", r["id"], True, "done")


def test_results_only_accept_known_outcomes(db):
    enable(db)
    r = response.propose(db, DEV, "defender_scan", now=at(5))
    response.decide(db, DEV, r["id"], "approve", confirm="defender_scan", now=at(6))
    response.fetch_tasks(db, DEV, now=at(7))
    with pytest.raises(ValueError):
        response.report(db, DEV, r["id"], True, "rm -rf /")


def test_incident_history_records_the_response_steps(db):
    enable(db)
    store.ingest(db, DEV, snap(files=locker()), now=at(70))
    iid = incidents.list_incidents(db, DEV)[0]["id"]
    r = response.propose(db, DEV, "terminate_process", TARGET, incident_id=iid, now=at(80))
    response.decide(db, DEV, r["id"], "approve", confirm="terminate_process", now=at(81))
    response.fetch_tasks(db, DEV, now=at(82))
    response.report(db, DEV, r["id"], False, "refused_mismatch", 0, now=at(83))
    events = [h["event"] for h in incidents.get(db, DEV, iid)["history"]]
    assert events[-3:] == ["response_approved", "response_failed"][-2:] or "response_proposed" in events
    assert {"response_proposed", "response_approved", "response_failed"} <= set(events)


def test_manual_steps_are_ticked_and_audited(db):
    store.ingest(db, DEV, snap(files=locker()), now=at(70))
    iid = incidents.list_incidents(db, DEV)[0]["id"]
    d = response.tick_manual(db, DEV, iid, 0, True, now=at(80))
    assert any(h["event"] == "manual_step_done" and h["step"] == 0 for h in d["history"])
    with pytest.raises(ValueError):
        response.tick_manual(db, DEV, iid, 99, True)
    assert "manual_step:0" in audit(db)


# ----------------------------------------------------------------------- evidence

def test_a_high_incident_seals_its_evidence_once_and_the_seal_detects_tampering(db):
    store.ingest(db, DEV, snap(files=locker()), now=at(70))
    store.ingest(db, DEV, snap(files=locker()), now=at(100))      # same level within 10 minutes: no second copy
    ev_ = response.evidence_list(db, DEV)
    assert len(ev_) == 1 and ev_[0]["severity"] == "critical" and len(ev_[0]["sha256"]) == 64
    full = response.evidence_get(db, DEV, ev_[0]["id"])
    assert full["intact"] is True and full["payload"]["incident"]["kind"] == "ransomware" and full["payload"]["file_windows_last_30_min"]
    with sqlite3.connect(db) as cx, pytest.raises(sqlite3.DatabaseError):
        cx.execute("UPDATE security_evidence SET payload='{}' WHERE id=?", (ev_[0]["id"],))   # insert-only
    with sqlite3.connect(db) as cx:
        cx.execute("DROP TRIGGER security_evidence_no_update")
        cx.execute("UPDATE security_evidence SET payload=payload || ' ' WHERE id=?", (ev_[0]["id"],))
    assert response.evidence_get(db, DEV, ev_[0]["id"])["intact"] is False                    # someone with file access changed it: visible
    assert response.evidence_get(db, "dev-b", ev_[0]["id"]) is None


def test_evidence_is_not_sealed_when_the_policy_says_no_or_the_incident_is_below_high(db):
    enable(db, auto_preserve=False)
    store.ingest(db, DEV, snap(files=locker()), now=at(70))
    assert response.evidence_list(db, DEV) == []
    enable(db)
    store.ingest(db, DEV, snap(events=[ev("task_created")]), now=at(5000))
    assert response.evidence_list(db, DEV) == []


def test_delete_my_data_erases_responses_and_evidence_but_keeps_the_policy(db):
    enable(db)
    store.ingest(db, DEV, snap(files=locker()), now=at(70))
    response.propose(db, DEV, "defender_scan", now=at(80))
    out = store.delete_device(db, DEV, now=at(90))
    assert out["responses"] == 1 and out["evidence"] == 1
    assert response.history(db, DEV) == [] and response.evidence_list(db, DEV) == []
    assert response.get_policy(db, DEV)["allow_terminate_process"] is True


# ----------------------------------------------------------------------- no shell

def test_there_is_no_way_to_send_a_command():
    assert set(security_api.ProposeIn.model_fields) == {"action", "target", "incident_id"}
    assert set(security_api.TargetIn.model_fields) == {"proc", "loc", "sig"}
    assert set(response.ACTIONS) == {"terminate_process", "defender_scan"}
    src = inspect.getsource(response) + inspect.getsource(response_agent) + inspect.getsource(security_api)
    for banned in ("shell=True", "os.system", "exec(", "eval("):
        assert banned not in src, banned
    with pytest.raises(Exception):
        security_api.ProposeIn.model_validate({"action": "terminate_process", "target": TARGET, "command": "calc.exe"})
    with pytest.raises(Exception):
        security_api.TargetIn.model_validate({**TARGET, "path": "C:\\x.exe"})
    with pytest.raises(Exception):
        security_api.ProposeIn.model_validate({"action": "run_script"})


# ----------------------------------------------------------------------- the laptop-side limits

class Proc:
    def __init__(self, pid, name, exe, ends=True):
        self.info = {"pid": pid, "name": name}
        self._exe, self.ended, self.killed, self.ends = exe, False, False, ends

    def exe(self):
        return self._exe

    def terminate(self):
        self.ended = True

    def wait(self, t):
        if not self.ends:
            raise TimeoutError

    def kill(self):
        self.killed = True


class Ps:
    def __init__(self, procs):
        self.procs = procs

    def process_iter(self, attrs=None):
        return iter(self.procs)


LOC = lambda exe: "temp" if "\\temp\\" in exe.lower() else "program_files" if exe.lower().startswith("c:\\program files") else "other"
SIG = lambda exe, loc: "microsoft" if "\\microsoft\\" in exe.lower() else "unsigned"


def run(task, procs, **kw):
    return response_agent.execute(task, Ps(procs), LOC, SIG, own_pid=1, **kw)


def test_it_ends_only_copies_that_still_match_what_the_finding_recorded():
    a = Proc(10, "dropper.exe", "C:\\Users\\bob\\AppData\\Local\\Temp\\dropper.exe")
    b = Proc(11, "dropper.exe", "D:\\Games\\dropper.exe")                   # same name, different place: not the one that was flagged
    c = Proc(12, "other.exe", "C:\\Users\\bob\\AppData\\Local\\Temp\\other.exe")
    ok, outcome, n = run({"action": "terminate_process", "target": TARGET}, [a, b, c])
    assert (ok, outcome, n) == (True, "done", 1) and a.ended and not b.ended and not c.ended


def test_a_stubborn_process_is_killed_after_the_grace_period_and_at_most_five_are_touched():
    stubborn = Proc(10, "dropper.exe", "C:\\u\\Temp\\dropper.exe", ends=False)
    many = [Proc(20 + i, "dropper.exe", "C:\\u\\Temp\\dropper.exe") for i in range(8)]
    ok, _, n = run({"action": "terminate_process", "target": TARGET}, [stubborn] + many)
    assert ok and n == response.MAX_KILL and stubborn.killed and sum(p.ended for p in many) == response.MAX_KILL - 1


def test_it_refuses_protected_names_trusted_programs_and_itself():
    for name in ("lsass.exe", "svchost.exe", "python.exe"):
        assert run({"action": "terminate_process", "target": {"proc": name, "loc": "temp", "sig": "unsigned"}}, [Proc(10, name, "C:\\Temp\\x.exe")])[1] == "refused_protected"
    assert run({"action": "terminate_process", "target": {"proc": "t.exe", "loc": "program_files", "sig": "signed"}}, [])[1] == "refused_trusted"
    me = Proc(1, "dropper.exe", "C:\\u\\Temp\\dropper.exe")
    assert run({"action": "terminate_process", "target": TARGET}, [me])[1] == "no_match" and not me.ended
    # a copy turned out to be a signed Microsoft binary now: stop entirely
    ms = Proc(10, "dropper.exe", "C:\\Program Files\\Microsoft\\dropper.exe")
    assert run({"action": "terminate_process", "target": TARGET}, [ms])[1] == "refused_trusted" and not ms.ended


def test_no_match_and_mismatch_are_reported_honestly():
    assert run({"action": "terminate_process", "target": TARGET}, [])[1:] == ("no_match", 0)
    other = Proc(10, "dropper.exe", "D:\\Games\\dropper.exe")
    assert run({"action": "terminate_process", "target": TARGET}, [other])[1:] == ("refused_mismatch", 0) and not other.ended


def test_a_process_it_cannot_inspect_is_left_alone():
    class Denied(Proc):
        def exe(self):
            raise PermissionError("denied")
    d = Denied(10, "dropper.exe", "")
    assert run({"action": "terminate_process", "target": TARGET}, [d])[1] == "no_match" and not d.ended


def test_the_scan_action_starts_defenders_own_scanner_and_nothing_else():
    started = []
    ok = run({"action": "defender_scan"}, [], spawn=lambda argv: started.append(argv) or True, scan_binary=lambda: "C:\\Defender\\MpCmdRun.exe")
    assert ok == (True, "done", 1) and started == [["C:\\Defender\\MpCmdRun.exe", "-Scan", "-ScanType", "1"]]
    assert run({"action": "defender_scan"}, [], spawn=lambda a: True, scan_binary=lambda: None)[:2] == (False, "error")
    assert run({"action": "run_script", "script": "calc"}, [])[:2] == (False, "error")        # anything else is an error, not an execution


def test_poll_and_run_reports_each_result_and_survives_an_unreachable_server():
    posted = []

    class Http:
        def get(self, url, params=None, headers=None, timeout=None):
            from collections import namedtuple
            return namedtuple("R", "status_code json")(200, lambda: {"tasks": [{"id": 7, "action": "terminate_process", "target": TARGET}]})

        def post(self, url, params=None, json=None, headers=None, timeout=None):
            posted.append((url, params, json))

    class Col:
        ps = Ps([])
        _loc = staticmethod(LOC)
        _sig_of = staticmethod(SIG)
    assert response_agent.poll_and_run(Http(), "http://x", "k", "dev-a", Col()) == 1
    assert posted == [("http://x/api/security/agent/tasks/7/result", {"device_id": "dev-a"}, {"ok": False, "outcome": "no_match", "count": 0})]

    class Down:
        def get(self, *a, **k):
            raise ConnectionError
    assert response_agent.poll_and_run(Down(), "http://x", "k", "d", Col()) == 0


# ----------------------------------------------------------------------- HTTP: who may do what

@pytest.fixture
def server(tmp_path):
    c = TestClient(create_app(tmp_path, KEY))
    peer = c.post("/api/admin/peers", json={"username": "u", "device_id": DEV}, headers=H).json()["device_key"]
    return c, tmp_path / "telemetry_context.db", {"x-api-key": peer}


def test_a_device_key_cannot_propose_approve_or_change_policy_but_can_fetch_its_own_tasks(server):
    c, db, peer = server
    c.put("/api/security/consent", json={"device_id": DEV, "accepted": True, "version": security.NOTICE_VERSION}, headers=H)
    assert c.put(f"/api/security/response/policy?device_id={DEV}", json={"allow_defender_scan": True}, headers=H).json()["allow_defender_scan"] is True
    r = c.post(f"/api/security/responses?device_id={DEV}", json={"action": "defender_scan"}, headers=H)
    assert r.status_code == 200, r.text
    rid = r.json()["id"]
    assert c.post(f"/api/security/responses?device_id={DEV}", json={"action": "defender_scan"}, headers=peer).status_code in (401, 403)
    assert c.put(f"/api/security/response/policy?device_id={DEV}", json={"allow_terminate_process": True}, headers=peer).status_code in (401, 403)
    assert c.post(f"/api/security/responses/{rid}/decision?device_id={DEV}", json={"decision": "approve", "confirm": "defender_scan"}, headers=peer).status_code in (401, 403)
    assert c.post(f"/api/security/responses/{rid}/decision?device_id={DEV}", json={"decision": "approve", "confirm": "nope"}, headers=H).status_code == 409
    assert c.post(f"/api/security/responses/{rid}/decision?device_id={DEV}", json={"decision": "approve", "confirm": "defender_scan"}, headers=H).json()["status"] == "approved"
    tasks = c.get(f"/api/security/agent/tasks?device_id={DEV}", headers=peer).json()["tasks"]
    assert [t["action"] for t in tasks] == ["defender_scan"]
    assert c.get("/api/security/agent/tasks?device_id=dev-other", headers=peer).status_code in (401, 403)           # not its device
    assert c.post(f"/api/security/agent/tasks/{rid}/result?device_id={DEV}", json={"ok": True, "outcome": "format_disk"}, headers=peer).status_code == 422
    done = c.post(f"/api/security/agent/tasks/{rid}/result?device_id={DEV}", json={"ok": True, "outcome": "done", "count": 1}, headers=peer)
    assert done.status_code == 200 and done.json()["status"] == "completed"
    hist = c.get(f"/api/security/responses?device_id={DEV}", headers=H).json()
    assert hist["responses"][0]["status"] == "completed" and "terminate_process" in hist["actions"]


def test_an_unverifiable_program_inside_windows_or_program_files_is_never_ended():
    # measured on a real laptop: the writer list can name an innocent program; "signature unknown" in a trusted folder must not be killable
    from telemetry import response_agent as ra

    class P:
        def __init__(self):
            self.info, self.ended = {"pid": 7, "name": "claude.exe"}, False

        def exe(self):
            return r"C:\Program Files\Claude\claude.exe"

        def terminate(self):
            self.ended = True

    class PS:
        def __init__(self, p):
            self.p = p

        def process_iter(self, _):
            return [self.p]
    p = P()
    ok, outcome, n = ra._terminate({"proc": "claude.exe", "loc": "program_files", "sig": "unknown"}, PS(p), lambda e: "program_files", lambda e, l: "unknown", own_pid=1)
    assert (ok, outcome, n) == (False, "refused_trusted", 0) and not p.ended
    ok, outcome, n = ra._terminate({"proc": "claude.exe", "loc": "temp", "sig": "unsigned"}, PS(p), lambda e: "program_files", lambda e, l: "unknown", own_pid=1)
    assert outcome == "refused_trusted" and not p.ended          # the running copy is the trusted one, whatever the finding said
