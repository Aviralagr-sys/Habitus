"""
src/telemetry/activity_api.py: HTTP side of "Activity awareness" (consent, ingest, what's-happening views).

  GET    /api/activity/privacy                  the notice shown before the person decides (admin key)
  GET    /api/activity/consent?device_id=       current decision (admin key, or that device's own key)
  PUT    /api/activity/consent                  Allow / Turn off. Admin key only: a device's own key can't grant itself consent
  POST   /api/activity/ingest                   one sample from the sampler. 403 unless consent is on for that device
  GET    /api/activity/now?device_id=           latest activity label + the programs behind it
  GET    /api/activity/timeline?device_id=&hours=
  GET    /api/activity/recent?device_id=        the exact stored records ("show what is stored")
  DELETE /api/activity/data?device_id=          erase everything stored for the device
"""

from __future__ import annotations

from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Literal, Optional

import json
import logging

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request
from fastapi.responses import FileResponse
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from telemetry import activity, activity_store as store

DEVICE_RE = r"^[A-Za-z0-9._-]{1,64}$"
APP_RE = r"^(_other|\??[\w .()+\-]{1,64})$"
MAX_BODY = 32_768   # a real sample is ~3 KB
MIN_GAP_S = 3.0   # a sender can't flood the table: at most one sample per few seconds per device


class AppIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    app: str = Field(pattern=APP_RE)
    procs: int = Field(ge=0, le=100_000)
    mem_mb: float = Field(ge=0, le=4_000_000)
    cpu_pct: float = Field(ge=0, le=100)
    risk: Literal["ok", "suspect"] = "ok"


class SampleIn(BaseModel):
    """Anything not listed here (window titles, URLs, command lines, paths...) is rejected, not ignored."""
    model_config = ConfigDict(extra="forbid")
    device_id: str = Field(pattern=DEVICE_RE)
    mem_total_mb: float = Field(gt=0, le=8_000_000)
    mem_used_pct: float = Field(ge=0, le=100)
    cpu_pct: float = Field(ge=0, le=100)
    idle_s: Optional[float] = Field(default=None, ge=0, le=3.2e8)
    fg_app: Optional[str] = Field(default=None, pattern=APP_RE)
    apps: List[AppIn] = Field(max_length=20)


class ConsentIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    device_id: str = Field(pattern=DEVICE_RE)
    accepted: bool
    version: int   # the notice version the person was shown


def _reject_constant(name: str):
    raise ValueError(f"{name} is not allowed")


def _parse_sample(raw: bytes) -> SampleIn:
    """Strict parse. Errors say where and why but never echo the submitted values back."""
    if len(raw) > MAX_BODY:
        raise HTTPException(413, "sample too large")
    try:
        return SampleIn.model_validate(json.loads(raw, parse_constant=_reject_constant))
    except ValidationError as e:
        raise HTTPException(422, [{"loc": list(x["loc"]), "msg": x["msg"]} for x in e.errors()[:5]])
    except ValueError:
        raise HTTPException(422, "invalid JSON")


def _enrich(apps: List[Dict[str, Any]], cat: activity.Catalog) -> List[Dict[str, Any]]:
    out = []
    for a in apps:
        info = cat.info(a["app"])
        out.append({**a, "label": info["label"], "kind": info["kind"]})
    return sorted(out, key=lambda a: a["mem_mb"], reverse=True)


def create_activity_router(context_db_path: Path | str, auth_dep: Callable, ingest_dep: Callable,
                           verify_ingest: Callable[[str, Optional[str]], Any], index_html: Optional[Path] = None) -> APIRouter:
    router = APIRouter()
    db = Path(context_db_path)
    cat = activity.load_catalog()
    with closing(store.connect(db)) as cx, cx:  # create the tables now (not under load) and drop expired rows
        store.purge(cx)
    admin = [Depends(auth_dep)]

    @router.get("/api/activity/privacy", dependencies=admin)
    def privacy() -> Dict[str, Any]:
        return activity.NOTICE

    @router.get("/api/activity/consent", dependencies=[Depends(ingest_dep)])
    def get_consent(device_id: str = Query(pattern=DEVICE_RE), x_api_key: str = Header(default="")) -> Dict[str, Any]:
        verify_ingest(x_api_key, device_id)
        return store.get_consent(db, device_id)

    @router.put("/api/activity/consent", dependencies=admin)
    def put_consent(body: ConsentIn) -> Dict[str, Any]:
        if body.accepted and body.version != activity.NOTICE_VERSION:
            raise HTTPException(409, "the privacy notice changed; reload and read the current one")
        return store.set_consent(db, body.device_id, body.accepted)

    @router.post("/api/activity/ingest", dependencies=[Depends(ingest_dep)])
    async def ingest(request: Request, x_api_key: str = Header(default="")) -> Dict[str, Any]:
        sample = _parse_sample(await request.body())
        verify_ingest(x_api_key, sample.device_id)
        if not store.get_consent(db, sample.device_id)["accepted"]:
            raise HTTPException(403, "consent_required")
        now = datetime.now(timezone.utc)
        if store.latest(db, sample.device_id, max_age_s=MIN_GAP_S, now=now):
            raise HTTPException(429, "too many samples")
        snap = sample.model_dump(exclude={"device_id"})
        v = store.save_snapshot(db, sample.device_id, snap, cat, now=now)
        return {"status": "ok", "activity": v["activity"]}

    @router.get("/api/activity/now", dependencies=admin)
    def now(device_id: str = Query(pattern=DEVICE_RE)) -> Dict[str, Any]:
        consent = store.get_consent(db, device_id)
        snap = store.latest(db, device_id) if consent["accepted"] else None
        if not snap:
            return {"consent": consent, "activity": None}
        v = activity.classify(snap, cat)
        fg = cat.info(snap["fg_app"])["label"] if snap["fg_app"] else None
        return {"consent": consent, "ts": snap["ts"], "activity": v, "foreground": fg, "idle_s": snap["idle_s"],
                "mem_total_mb": snap["mem_total_mb"], "mem_used_pct": snap["mem_used_pct"], "cpu_pct": snap["cpu_pct"],
                "apps": _enrich(snap["apps"], cat)}

    @router.get("/api/activity/timeline", dependencies=admin)
    def timeline(device_id: str = Query(pattern=DEVICE_RE), hours: float = 6) -> Dict[str, Any]:
        end = datetime.now(timezone.utc)
        start = end - timedelta(hours=max(0.25, min(168.0, hours)))
        runs = store.timeline(db, device_id, start, end)
        for r in runs:
            r["label"] = cat.kind_label(r["activity"])
        return {"device_id": device_id, "start": store.iso(start), "end": store.iso(end), "runs": runs}

    @router.get("/api/activity/recent", dependencies=admin)
    def recent(device_id: str = Query(pattern=DEVICE_RE), limit: int = 20) -> Dict[str, Any]:
        return store.recent_rows(db, device_id, limit)

    @router.delete("/api/activity/data", dependencies=admin)
    def erase(device_id: str = Query(pattern=DEVICE_RE)) -> Dict[str, Any]:
        return {"deleted": store.delete_device(db, device_id)}

    index = index_html or Path(__file__).resolve().parents[2] / "frontend" / "dist" / "index.html"
    if index.exists():
        # Mounted before server.py's own "/" (frozen), so this answers first. Without no-cache, browsers keep an old
        # index.html after a deploy and request asset files that no longer exist.
        @router.get("/", include_in_schema=False)
        def home() -> FileResponse:
            return FileResponse(index, headers={"Cache-Control": "no-cache"})

    try:   # the Security monitoring sibling rides on this mount, so the frozen server.py needs no change
        from telemetry.security_api import create_security_router
        router.include_router(create_security_router(db, auth_dep=auth_dep, ingest_dep=ingest_dep, verify_ingest=verify_ingest))
    except Exception:
        logging.getLogger(__name__).exception("Could not mount the security router")

    return router
