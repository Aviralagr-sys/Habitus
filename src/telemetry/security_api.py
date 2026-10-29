"""
src/telemetry/security_api.py: HTTP side of "Security monitoring" (consent, ingest, findings).

  GET    /api/security/privacy                     the notice shown before the person decides (admin key)
  GET    /api/security/consent?device_id=          current decision (admin key, or that device's own key)
  PUT    /api/security/consent                     Allow / Turn off. Admin key only: a device's key can't grant itself consent
  POST   /api/security/ingest                      one snapshot from the sampler. 403 unless consent is on for that device
  GET    /api/security/overview?device_id=         score, protection checklist, active findings
  GET    /api/security/findings?device_id=&status= findings by status (active | open | acknowledged | safe | resolved | all)
  POST   /api/security/findings/{id}/action       acknowledge | safe | reopen
  GET    /api/security/recent?device_id=           the exact stored records ("show what is stored")
  GET    /api/security/audit?device_id=            what was done, and when
  DELETE /api/security/data?device_id=             erase the snapshot, baseline and findings

Mounted by activity_api.create_activity_router so the frozen server.py needs no change.
"""

from __future__ import annotations

from contextlib import closing
from datetime import datetime, timezone
import ipaddress
import json
from pathlib import Path
from typing import Any, Callable, Dict, List, Literal, Optional

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from telemetry import incidents, response, security, security_store as store, security_views as views
from telemetry.security_models import (AccountsIn, AgentIn, EventAggIn, EventSrcIn, FileWindowIn, NetIn, Posture2In,
                                       UsbIn, EVENT_TYPES)

DEVICE_RE = r"^[A-Za-z0-9._-]{1,64}$"
MAX_BODY = 131_072   # a real snapshot is a few KB; 300 startup entries plus 30 file windows is still under 100 KB
MIN_GAP_S = 3.0      # a sender can't flood the table: at most one snapshot per few seconds per device

Loc = Literal["system", "program_files", "user_profile", "dev_root", "temp", "downloads", "other", "unknown"]
Sig = Literal["signed", "microsoft", "unsigned", "invalid", "unknown"]
Name = Field(pattern=security.NAME_RE)


class _Strict(BaseModel):
    """Anything not listed (window titles, URLs, command lines, paths...) is rejected, not ignored."""
    model_config = ConfigDict(extra="forbid")


class FirewallIn(_Strict):
    domain: Optional[bool] = None
    private: Optional[bool] = None
    public: Optional[bool] = None


class PostureIn(_Strict):
    defender_realtime: Optional[bool] = None
    defender_sig_age_days: Optional[int] = Field(default=None, ge=0, le=3650)
    firewall: FirewallIn = FirewallIn()
    rdp_enabled: Optional[bool] = None


class PersistIn(_Strict):
    kind: Literal["run_key", "startup_folder", "scheduled_task", "service"]
    name: str = Name
    exe: Optional[str] = Field(default=None, pattern=security.NAME_RE)
    loc: Loc = "unknown"
    sig: Sig = "unknown"


class ListenerIn(_Strict):
    port: int = Field(ge=1, le=65535)
    exposed: bool
    proc: str = Name
    loc: Loc = "unknown"
    sig: Sig = "unknown"


class ChainIn(_Strict):
    parent: str = Name
    child: str = Name


class BeaconIn(_Strict):
    proc: str = Name
    dest: str
    port: int = Field(ge=1, le=65535)
    n: int = Field(ge=2, le=100_000)
    interval_s: float = Field(ge=1, le=86_400)
    jitter: float = Field(ge=0, le=1)
    loc: Loc = "unknown"
    sig: Sig = "unknown"

    @field_validator("dest")
    @classmethod
    def _public_address(cls, v: str) -> str:
        try:
            ip = ipaddress.ip_address(v)
        except ValueError:
            raise ValueError("not an IP address")
        if not ip.is_global:
            raise ValueError("not a public address")
        return str(ip)


class DefenderEventIn(_Strict):
    id: Literal[1116, 1117, 1118, 1119]
    age_min: int = Field(ge=0, le=60 * 24 * 30)
    threat: str = Field(pattern=security.THREAT_RE)


class CoverageIn(_Strict):
    posture: bool = False
    persistence: bool = False
    listeners: bool = False
    chains: bool = False
    beacons: bool = False
    defender_events: bool = False
    failed_logons: bool = False
    files: bool = False          # the folder watcher is running (so "no file activity" is a measurement, not silence)
    posture2: bool = False
    events: bool = False         # at least one Windows event log was read
    net: bool = False
    usb: bool = False
    accounts: bool = False


class SnapshotIn(_Strict):
    device_id: str = Field(pattern=DEVICE_RE)
    posture: PostureIn = PostureIn()
    persistence: List[PersistIn] = Field(default=[], max_length=300)
    listeners: List[ListenerIn] = Field(default=[], max_length=200)
    chains: List[ChainIn] = Field(default=[], max_length=50)
    beacons: List[BeaconIn] = Field(default=[], max_length=20)
    defender_events: List[DefenderEventIn] = Field(default=[], max_length=30)
    failed_logons: Optional[int] = Field(default=None, ge=0, le=1_000_000)
    coverage: CoverageIn = CoverageIn()
    # Added in notice v2. All optional, so an older sampler still validates (it just reports less).
    files: List[FileWindowIn] = Field(default=[], max_length=30)
    posture2: Optional[Posture2In] = None
    events: List[EventAggIn] = Field(default=[], max_length=len(EVENT_TYPES))
    eventsrc: List[EventSrcIn] = Field(default=[], max_length=6)
    net: Optional[NetIn] = None
    usb: Optional[UsbIn] = None
    accounts: Optional[AccountsIn] = None
    agent: Optional[AgentIn] = None


class ConsentIn(_Strict):
    device_id: str = Field(pattern=DEVICE_RE)
    accepted: bool
    version: int   # the notice version the person was shown


class ActionIn(_Strict):
    action: Literal["acknowledge", "safe", "reopen"]


class IncidentStatusIn(_Strict):
    status: Literal["open", "investigating", "resolved", "false_positive", "accepted_risk"]
    note: str = Field(default="", max_length=incidents.NOTE_MAX)


class ManualStepIn(_Strict):
    step: int = Field(ge=0, le=20)
    done: bool = True


class PolicyIn(_Strict):
    auto_preserve_evidence: bool = True
    allow_terminate_process: bool = False
    allow_defender_scan: bool = False


class TargetIn(_Strict):
    proc: str = Name
    loc: Loc = "unknown"
    sig: Sig = "unknown"


class ProposeIn(_Strict):
    action: Literal["terminate_process", "defender_scan"]
    target: Optional[TargetIn] = None
    incident_id: Optional[int] = Field(default=None, ge=1)


class DecisionIn(_Strict):
    decision: Literal["approve", "reject", "cancel"]
    confirm: str = Field(default="", max_length=40)


class TaskResultIn(_Strict):
    ok: bool
    outcome: Literal["done", "no_match", "refused_protected", "refused_mismatch", "refused_trusted", "error"]
    count: int = Field(default=0, ge=0, le=1000)


def _reject_constant(name: str):
    raise ValueError(f"{name} is not allowed")


def _parse(raw: bytes) -> SnapshotIn:
    """Strict parse. Errors say where and why but never echo the submitted values back."""
    if len(raw) > MAX_BODY:
        raise HTTPException(413, "snapshot too large")
    try:
        return SnapshotIn.model_validate(json.loads(raw, parse_constant=_reject_constant))
    except ValidationError as e:
        raise HTTPException(422, [{"loc": list(x["loc"]), "msg": x["msg"]} for x in e.errors()[:5]])
    except ValueError:
        raise HTTPException(422, "invalid JSON")


def create_security_router(context_db_path: Path | str, auth_dep: Callable, ingest_dep: Callable,
                           verify_ingest: Callable[[str, Optional[str]], Any]) -> APIRouter:
    router = APIRouter()
    db = Path(context_db_path)
    cat = security.load_catalog()
    with closing(store.connect(db)) as cx, cx:   # create the tables now (not under load) and drop expired rows
        store.purge(cx)
    admin = [Depends(auth_dep)]

    @router.get("/api/security/privacy", dependencies=admin)
    def privacy() -> Dict[str, Any]:
        return security.NOTICE

    @router.get("/api/security/coverage", dependencies=admin)
    def coverage() -> Dict[str, Any]:
        return security.load_coverage()

    @router.get("/api/security/consent", dependencies=[Depends(ingest_dep)])
    def get_consent(device_id: str = Query(pattern=DEVICE_RE), x_api_key: str = Header(default="")) -> Dict[str, Any]:
        verify_ingest(x_api_key, device_id)
        return store.get_consent(db, device_id)

    @router.put("/api/security/consent", dependencies=admin)
    def put_consent(body: ConsentIn) -> Dict[str, Any]:
        if body.accepted and body.version != security.NOTICE_VERSION:
            raise HTTPException(409, "the privacy notice changed; reload and read the current one")
        return store.set_consent(db, body.device_id, body.accepted)

    @router.post("/api/security/ingest", dependencies=[Depends(ingest_dep)])
    async def ingest(request: Request, x_api_key: str = Header(default="")) -> Dict[str, Any]:
        snap = _parse(await request.body())
        verify_ingest(x_api_key, snap.device_id)
        if not store.get_consent(db, snap.device_id)["accepted"]:
            raise HTTPException(403, "consent_required")
        now = datetime.now(timezone.utc)
        last = store.latest_snapshot(db, snap.device_id)
        if last and (now - store.parse(last["ts"])).total_seconds() < MIN_GAP_S:
            raise HTTPException(429, "too many snapshots")
        res = store.ingest(db, snap.device_id, snap.model_dump(exclude={"device_id"}), now=now, cat=cat)
        return {"status": "ok", **res}

    @router.get("/api/security/overview", dependencies=admin)
    def overview(device_id: str = Query(pattern=DEVICE_RE)) -> Dict[str, Any]:
        return store.overview(db, device_id)

    @router.get("/api/security/findings", dependencies=admin)
    def findings(device_id: str = Query(pattern=DEVICE_RE),
                 status: Literal["active", "open", "acknowledged", "safe", "resolved", "all"] = "active",
                 limit: int = 100) -> Dict[str, Any]:
        return {"device_id": device_id, "findings": store.findings(db, device_id, status, limit)}

    @router.post("/api/security/findings/{finding_id}/action", dependencies=admin)
    def action(finding_id: int, body: ActionIn, device_id: str = Query(pattern=DEVICE_RE)) -> Dict[str, Any]:
        try:
            row = store.act(db, device_id, finding_id, body.action)
        except ValueError as e:
            raise HTTPException(409, str(e))
        if row is None:
            raise HTTPException(404, "no such finding")
        return row

    @router.get("/api/security/recent", dependencies=admin)
    def recent(device_id: str = Query(pattern=DEVICE_RE)) -> Dict[str, Any]:
        return store.recent_rows(db, device_id)

    @router.get("/api/security/audit", dependencies=admin)
    def audit(device_id: str = Query(pattern=DEVICE_RE), limit: int = 50) -> Dict[str, Any]:
        return {"device_id": device_id, "entries": store.audit_rows(db, device_id, limit)}

    @router.delete("/api/security/data", dependencies=admin)
    def erase(device_id: str = Query(pattern=DEVICE_RE)) -> Dict[str, Any]:
        return {"deleted": store.delete_device(db, device_id)}

    telemetry_db = db.with_name("telemetry.db")
    dev = Query(pattern=DEVICE_RE)

    # ---- the views (read-only; each answers with a `state` so a missing reading is never shown as a good one)
    @router.get("/api/security/summary", dependencies=admin)
    def summary(device_id: str = dev) -> Dict[str, Any]:
        return views.summary(db, device_id)

    @router.get("/api/security/coverage/live", dependencies=admin)
    def coverage_live(device_id: str = dev) -> Dict[str, Any]:
        return views.coverage_live(db, device_id)

    @router.get("/api/security/posture", dependencies=admin)
    def posture_view(device_id: str = dev) -> Dict[str, Any]:
        return views.posture_view(db, device_id)

    @router.get("/api/security/ransomware", dependencies=admin)
    def ransomware_view(device_id: str = dev) -> Dict[str, Any]:
        return views.ransomware_view(db, device_id)

    @router.get("/api/security/events", dependencies=admin)
    def events_view(device_id: str = dev, limit: int = 100) -> Dict[str, Any]:
        return views.events_view(db, device_id, limit=limit)

    @router.get("/api/security/network", dependencies=admin)
    def network_view(device_id: str = dev) -> Dict[str, Any]:
        return views.network_view(db, device_id)

    @router.get("/api/security/processes", dependencies=admin)
    def processes_view(device_id: str = dev) -> Dict[str, Any]:
        return views.processes_view(db, device_id)

    @router.get("/api/security/agent-health", dependencies=admin)
    def agent_health(device_id: str = dev) -> Dict[str, Any]:
        return views.agent_view(db, device_id)

    @router.get("/api/security/anomalies", dependencies=admin)
    def anomalies(device_id: str = dev) -> Dict[str, Any]:
        return views.anomalies_view(db, telemetry_db, device_id)

    @router.get("/api/security/config", dependencies=admin)
    def config() -> Dict[str, Any]:
        return views.config_view()

    # ---- incidents
    @router.get("/api/security/incidents", dependencies=admin)
    def incident_list(device_id: str = dev, status: Literal["active", "all", "open", "investigating", "resolved", "false_positive", "accepted_risk"] = "active",
                      limit: int = 100) -> Dict[str, Any]:
        b = views.base(db, device_id)
        return {"device_id": device_id, "state": b["state"], "message": b["message"], "incidents": incidents.list_incidents(db, device_id, status, limit)}

    def _incident_detail(device_id: str, iid: int) -> Dict[str, Any]:
        d = incidents.get(db, device_id, iid)
        if d is None:
            raise HTTPException(404, "no such incident")
        d["responses"] = [r for r in response.history(db, device_id, 100) if r["incident_id"] == iid]
        done = {h["step"] for h in d["history"] if h["event"] == "manual_step_done"} - {h["step"] for h in d["history"] if h["event"] == "manual_step_undone"}
        d["manual_steps"] = [{"index": i, "text": t, "done": i in done} for i, t in enumerate(response.manual_steps(d["kind"]))]
        return d

    @router.get("/api/security/incidents/{iid}", dependencies=admin)
    def incident_get(iid: int, device_id: str = dev) -> Dict[str, Any]:
        return _incident_detail(device_id, iid)

    @router.post("/api/security/incidents/{iid}/status", dependencies=admin)
    def incident_status(iid: int, body: IncidentStatusIn, device_id: str = dev) -> Dict[str, Any]:
        try:
            if incidents.set_status(db, device_id, iid, body.status, body.note) is None:
                raise HTTPException(404, "no such incident")
        except ValueError as e:
            raise HTTPException(409, str(e))
        return _incident_detail(device_id, iid)

    @router.post("/api/security/incidents/{iid}/manual", dependencies=admin)
    def incident_manual(iid: int, body: ManualStepIn, device_id: str = dev) -> Dict[str, Any]:
        try:
            if response.tick_manual(db, device_id, iid, body.step, body.done) is None:
                raise HTTPException(404, "no such incident")
        except ValueError as e:
            raise HTTPException(409, str(e))
        return _incident_detail(device_id, iid)

    # ---- response (policy, proposals, approval, evidence)
    @router.get("/api/security/responses", dependencies=admin)
    def responses(device_id: str = dev) -> Dict[str, Any]:
        return {"device_id": device_id, "policy": response.get_policy(db, device_id), "actions": response.ACTIONS, "responses": response.history(db, device_id),
                "evidence": response.evidence_list(db, device_id)}

    @router.get("/api/security/response/policy", dependencies=admin)
    def policy_get(device_id: str = dev) -> Dict[str, Any]:
        return response.get_policy(db, device_id)

    @router.put("/api/security/response/policy", dependencies=admin)
    def policy_put(body: PolicyIn, device_id: str = dev) -> Dict[str, Any]:
        return response.set_policy(db, device_id, body.auto_preserve_evidence, body.allow_terminate_process, body.allow_defender_scan)

    @router.post("/api/security/responses", dependencies=admin)
    def propose(body: ProposeIn, device_id: str = dev) -> Dict[str, Any]:
        try:
            return response.propose(db, device_id, body.action, body.target.model_dump() if body.target else None, body.incident_id)
        except PermissionError as e:
            raise HTTPException(403, str(e))
        except LookupError as e:
            raise HTTPException(404, str(e))
        except OverflowError as e:
            raise HTTPException(429, str(e))
        except ValueError as e:
            raise HTTPException(422, str(e))

    @router.post("/api/security/responses/{rid}/decision", dependencies=admin)
    def decide(rid: int, body: DecisionIn, device_id: str = dev) -> Dict[str, Any]:
        try:
            return response.decide(db, device_id, rid, body.decision, body.confirm)
        except LookupError as e:
            raise HTTPException(404, str(e))
        except PermissionError as e:
            raise HTTPException(403, str(e))
        except ValueError as e:
            raise HTTPException(409, str(e))

    @router.get("/api/security/evidence/{eid}", dependencies=admin)
    def evidence(eid: int, device_id: str = dev) -> Dict[str, Any]:
        e = response.evidence_get(db, device_id, eid)
        if e is None:
            raise HTTPException(404, "no such evidence")
        return e

    # ---- what the sampler fetches and reports (the device's own key; consent must be on)
    @router.get("/api/security/agent/tasks", dependencies=[Depends(ingest_dep)])
    def agent_tasks(device_id: str = dev, x_api_key: str = Header(default="")) -> Dict[str, Any]:
        verify_ingest(x_api_key, device_id)
        return {"tasks": response.fetch_tasks(db, device_id)}

    @router.post("/api/security/agent/tasks/{rid}/result", dependencies=[Depends(ingest_dep)])
    def agent_result(rid: int, body: TaskResultIn, device_id: str = dev, x_api_key: str = Header(default="")) -> Dict[str, Any]:
        verify_ingest(x_api_key, device_id)
        if not store.get_consent(db, device_id)["accepted"]:
            raise HTTPException(403, "consent_required")
        try:
            return response.report(db, device_id, rid, body.ok, body.outcome, body.count)
        except LookupError as e:
            raise HTTPException(404, str(e))
        except ValueError as e:
            raise HTTPException(409, str(e))

    return router
