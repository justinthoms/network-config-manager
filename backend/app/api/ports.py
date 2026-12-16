# Copyright (c) 2026 Justin Thomas. Licensed under the MIT License (see LICENSE).
# Network Config Manager™ and NCM™ are trademarks of Justin Thomas.

"""Port configuration copy / move / swap on one device (Super Admin only)."""
import json

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.deps import require_permission
from app.core.database import get_db
from app.models.device import Device
from app.models.port_job import PortJob
from app.services import portops, vlanops
from app.services.audit import record_audit

router = APIRouter()
PERM = "ports.change"


def _sa(user):
    if user.role != "super_admin":
        raise HTTPException(403, "Only a Super Admin can change device configuration")


class PlanIn(BaseModel):
    device_id: int
    op: str = Field(pattern="^(copy|move|swap)$")
    source: str = Field(min_length=1, max_length=100)
    target: str = Field(min_length=1, max_length=100)
    source_after: str = Field(default="keep", pattern="^(keep|shutdown|clear|clear_shutdown)$")
    target_admin: str = Field(default="source", pattern="^(source|keep)$")


class ConfirmIn(BaseModel):
    confirm: str = ""


def _out(j: PortJob, full=True):
    p = json.loads(j.preview)
    o = {"id": j.id, "device_id": j.device_id, "op": j.op, "source": j.source, "target": j.target, "status": j.status,
         "created_by": j.created_by, "created_at": j.created_at.isoformat() if j.created_at else None,
         "pushed_at": j.pushed_at.isoformat() if j.pushed_at else None,
         "rolled_back_at": j.rolled_back_at.isoformat() if j.rolled_back_at else None,
         "hostname": p["device"]["hostname"], "results": json.loads(j.results or "{}")}
    if full:
        o["preview"] = portops.public(p)
    return o


@router.get("/devices")
def supported_devices(db: Session = Depends(get_db), user=Depends(require_permission(PERM))):
    _sa(user)
    return [{"id": d.id, "hostname": d.hostname, "vendor": d.vendor, "site": d.site}
            for d in db.query(Device).order_by(Device.hostname) if (d.vendor or "").lower() in portops.SUPPORTED]


@router.get("/device/{device_id}")
def device_ports(device_id: int, db: Session = Depends(get_db), user=Depends(require_permission(PERM))):
    _sa(user)
    d = db.get(Device, device_id)
    if not d:
        raise HTTPException(404, "Device not found")
    return {"device": {"id": d.id, "hostname": d.hostname, "vendor": d.vendor}, "write_enabled": vlanops.write_enabled(db),
            **portops.ports(db, d)}


@router.post("/plan")
def make_plan(data: PlanIn, db: Session = Depends(get_db), user=Depends(require_permission(PERM))):
    _sa(user)
    try:
        p = portops.plan(db, data.device_id, data.op, data.source, data.target, data.source_after, data.target_admin)
    except portops.PortError as exc:
        raise HTTPException(400, str(exc))
    j = PortJob(device_id=data.device_id, op=data.op, source=p["source"], target=p["target"], preview=json.dumps(p),
                created_by=user.username)
    db.add(j)
    db.commit()
    db.refresh(j)
    return _out(j)


@router.get("/jobs")
def jobs(device_id: int | None = None, db: Session = Depends(get_db), user=Depends(require_permission(PERM))):
    _sa(user)
    q = db.query(PortJob).filter(PortJob.status != "preview")
    if device_id:
        q = q.filter(PortJob.device_id == device_id)
    return [_out(j, full=False) for j in q.order_by(PortJob.id.desc()).limit(30)]


@router.get("/jobs/{jid}")
def job(jid: int, db: Session = Depends(get_db), user=Depends(require_permission(PERM))):
    _sa(user)
    j = db.get(PortJob, jid)
    if not j:
        raise HTTPException(404, "Job not found")
    return _out(j)


def _guard(db, j, data, user):
    _sa(user)
    if not j:
        raise HTTPException(404, "Job not found")
    if not vlanops.write_enabled(db):
        raise HTTPException(403, "Configuration changes are turned off. A Super Admin can turn them on in VLANs, Settings.")
    if data.confirm.strip().lower() != j.target.strip().lower():
        raise HTTPException(400, f"Type the port name ({j.target}) to confirm")


@router.post("/jobs/{jid}/push")
def push(jid: int, data: ConfirmIn, db: Session = Depends(get_db), user=Depends(require_permission(PERM))):
    j = db.get(PortJob, jid)
    _guard(db, j, data, user)
    if j.status != "preview":
        raise HTTPException(400, "This plan was already pushed. Make a new preview.")
    if not json.loads(j.preview)["ok"]:
        raise HTTPException(400, "The plan does not pass the checks")
    record_audit(db, user, "PORT_JOB_PUSH", "device", j.device_id, details=f"job {j.id}: {j.op} {j.source} -> {j.target}")
    portops.run(db, j, user)
    return _out(j)


@router.post("/jobs/{jid}/rollback")
def rollback(jid: int, data: ConfirmIn, db: Session = Depends(get_db), user=Depends(require_permission(PERM))):
    j = db.get(PortJob, jid)
    _guard(db, j, data, user)
    if j.status not in ("done", "failed", "verify_failed"):
        raise HTTPException(400, "Only a pushed change can be rolled back")
    record_audit(db, user, "PORT_JOB_ROLLBACK", "device", j.device_id, details=f"job {j.id}")
    portops.run(db, j, user, rollback=True)
    return _out(j)
