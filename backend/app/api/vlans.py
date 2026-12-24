# Copyright (c) 2026 Justin Thomas. Licensed under the MIT License (see LICENSE).
# Network Config Manager™ and NCM™ are trademarks of Justin Thomas.

import json

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.deps import require_permission
from app.core.database import get_db
from app.models.vlan_job import VlanJob
from app.services import settings_store as store
from app.services import vlanops
from app.services.audit import record_audit

from app.api.ports import _claim  # noqa: E402

router = APIRouter()


class SettingsIn(BaseModel):
    write_enabled: bool | None = None
    lldp_auto: bool | None = None


class LldpIn(BaseModel):
    device_ids: list[int] = Field(min_length=1, max_length=1000)
    confirm: str = ""


class PathIn(BaseModel):
    endpoints: list[int] = Field(min_length=2, max_length=50)


class DevicePlan(BaseModel):
    id: int
    tagged: list[str] = Field(default_factory=list, max_length=500)
    untagged: list[str] = Field(default_factory=list, max_length=500)


class PlanIn(BaseModel):
    vlan: int
    name: str = Field(default="", max_length=32)
    mode: str = Field(default="manual", pattern="^(manual|auto)$")
    stp_root: int | None = None
    devices: list[DevicePlan] = Field(min_length=1, max_length=100)


class ConfirmIn(BaseModel):
    confirm: int


def _job_out(j: VlanJob, full=True):
    d = {"id": j.id, "vlan": j.vlan_id, "name": j.name, "mode": j.mode, "status": j.status, "created_by": j.created_by,
         "created_at": j.created_at.isoformat() if j.created_at else None,
         "pushed_at": j.pushed_at.isoformat() if j.pushed_at else None,
         "rolled_back_at": j.rolled_back_at.isoformat() if j.rolled_back_at else None}
    p = json.loads(j.preview)
    d["devices"] = len(p["devices"])
    if full:
        d["plan"] = p
        d["results"] = json.loads(j.results or "{}")
    return d


@router.get("/settings")
def get_settings(db: Session = Depends(get_db), user=Depends(require_permission("vlan.view"))):
    return {"write_enabled": vlanops.write_enabled(db), "providers": sorted(vlanops.PROVISION),
            "lldp_auto": store.get(db, vlanops.K_LLDP_AUTO, "0") == "1",
            "lldp_off": vlanops.links(db).get("lldp_off", []),
            "links": {k: v for k, v in vlanops.links(db).items() if k != "links"} | {"count": len(vlanops.links(db).get("links", []))}}


@router.put("/settings")
def put_settings(data: SettingsIn, db: Session = Depends(get_db), user=Depends(require_permission("vlan.manage"))):
    _super_admin_only(user)
    if data.write_enabled is not None:
        store.set(db, vlanops.K_WRITE, "1" if data.write_enabled else "0")
    if data.lldp_auto is not None:
        store.set(db, vlanops.K_LLDP_AUTO, "1" if data.lldp_auto else "0")
    record_audit(db, user, "CONFIG_WRITE_SETTING", "system", "vlan",
                 details=f"write_enabled={data.write_enabled};lldp_auto={data.lldp_auto}")
    return {"write_enabled": vlanops.write_enabled(db), "lldp_auto": store.get(db, vlanops.K_LLDP_AUTO, "0") == "1"}


@router.get("/inventory")
def inventory(db: Session = Depends(get_db), user=Depends(require_permission("vlan.view"))):
    return vlanops.inventory(db)


@router.get("/network")
def network(db: Session = Depends(get_db), user=Depends(require_permission("vlan.view"))):
    """STP modes, MST regions (and splits), MPLS PE/P routers and VXLAN devices found in the backups."""
    return vlanops.network_overview(db)


@router.get("/list")
def vlan_list(db: Session = Depends(get_db), user=Depends(require_permission("vlan.view"))):
    return vlanops.vlan_list(db)


@router.get("/map/{vid}")
def vlan_map(vid: int, db: Session = Depends(get_db), user=Depends(require_permission("vlan.view"))):
    if not 1 <= vid <= 4094:
        raise HTTPException(400, "VLAN ID must be 1-4094")
    return vlanops.vlan_map(db, vid)


@router.post("/discover")
def discover(db: Session = Depends(get_db), user=Depends(require_permission("vlan.discover"))):
    from app.core.rbac import has_permission
    data = vlanops.discover(db, user)
    record_audit(db, user, "VLAN_DISCOVER", "system", "lldp", details=f"links={len(data['links'])}")
    auto = None
    if (data.get("lldp_off") and store.get(db, vlanops.K_LLDP_AUTO, "0") == "1" and vlanops.write_enabled(db)
            and user.role == "super_admin" and has_permission(user.role, "vlan.push")):
        auto = vlanops.lldp_enable(db, user, [x["id"] for x in data["lldp_off"]])
        if auto["ok"]:
            vlanops.rediscover_later()
    return {k: v for k, v in data.items() if k != "links"} | {"count": len(data["links"]), "lldp_enabled": auto}


@router.post("/lldp/enable")
def lldp_enable(data: LldpIn, db: Session = Depends(get_db), user=Depends(require_permission("vlan.push"))):
    _super_admin_only(user)
    if not vlanops.write_enabled(db):
        raise HTTPException(403, "Configuration changes are turned off. A Super Admin can turn them on in VLANs.")
    if data.confirm.strip().upper() != "LLDP":
        raise HTTPException(400, "Type LLDP to confirm")
    r = vlanops.lldp_enable(db, user, data.device_ids)
    if r["ok"]:
        vlanops.rediscover_later()
    return r


@router.get("/links")
def get_links(db: Session = Depends(get_db), user=Depends(require_permission("vlan.view"))):
    return vlanops.links(db)


@router.post("/path")
def path(data: PathIn, db: Session = Depends(get_db), user=Depends(require_permission("vlan.plan"))):
    try:
        return vlanops.find_path(db, data.endpoints)
    except vlanops.VlanError as exc:
        raise HTTPException(400, str(exc))


@router.post("/preview")
def preview(data: PlanIn, db: Session = Depends(get_db), user=Depends(require_permission("vlan.plan"))):
    try:
        result = vlanops.plan(db, data.model_dump())
    except vlanops.VlanError as exc:
        raise HTTPException(400, str(exc))
    job = VlanJob(vlan_id=result["vlan"], name=result["name"], mode=data.mode, preview=json.dumps(result),
                  status="preview", created_by=user.username)
    db.add(job)
    db.commit()
    db.refresh(job)
    return {"job_id": job.id, **result}


@router.get("/jobs")
def jobs(db: Session = Depends(get_db), user=Depends(require_permission("vlan.view"))):
    rows = db.query(VlanJob).filter(VlanJob.status != "preview").order_by(VlanJob.id.desc()).limit(100).all()
    return [_job_out(j, full=False) for j in rows]


@router.get("/jobs/{jid}")
def job(jid: int, db: Session = Depends(get_db), user=Depends(require_permission("vlan.view"))):
    j = db.get(VlanJob, jid)
    if not j:
        raise HTTPException(404, "Job not found")
    return _job_out(j)


def _super_admin_only(user):
    if getattr(user, "role", None) != "super_admin":
        raise HTTPException(403, "Only a Super Admin can change device configuration")


def _same_devices(db, j):
    """The plan names devices by id; make sure each id is still the device it was made for."""
    from app.models.device import Device
    for d in json.loads(j.preview)["devices"]:
        dev = db.get(Device, d["id"])
        if dev is None or (d.get("hostname") and dev.hostname != d["hostname"]):
            raise HTTPException(409, f"{d.get('hostname') or d['id']} was deleted or renamed since this plan was made. "
                                     "Make a new preview.")


def _run(db, j, user, was, rollback=False):
    try:
        vlanops.run_job(db, j, user, rollback=rollback)
    except Exception:
        db.rollback()
        j.status = was if rollback and was != "running" else "failed"
        db.commit()
        raise


def _guard(db, j, data, user):
    _super_admin_only(user)
    if not j:
        raise HTTPException(404, "Job not found")
    if not vlanops.write_enabled(db):
        raise HTTPException(403, "Configuration changes are turned off. A Super Admin can turn them on in VLANs, Settings.")
    if data.confirm != j.vlan_id:
        raise HTTPException(400, f"Type the VLAN ID ({j.vlan_id}) to confirm")


@router.post("/jobs/{jid}/push")
def push(jid: int, data: ConfirmIn, db: Session = Depends(get_db), user=Depends(require_permission("vlan.push"))):
    j = db.get(VlanJob, jid)
    _guard(db, j, data, user)
    if j.status != "preview":
        raise HTTPException(400, "This plan was already pushed. Make a new preview.")
    _same_devices(db, j)
    p = json.loads(j.preview)
    # re-check against the newest backups: something may have changed since the preview
    fresh = vlanops.plan(db, {"vlan": p["vlan"], "name": p["name"], "stp_root": (p.get("stp") or {}).get("chosen_root"),
                              "devices": [{"id": d["id"], "tagged": d["tagged"], "untagged": d["untagged"]} for d in p["devices"]]})
    if not fresh["ok"]:
        raise HTTPException(409, "The plan no longer passes the checks: " + "; ".join(c["msg"] for c in fresh["checks"] if c["level"] == "error")[:400])
    if not fresh["changes"]:
        raise HTTPException(400, "Nothing to change: every port already carries this VLAN")
    was = _claim(db, VlanJob, j, ("preview",))
    j.preview = json.dumps(fresh)
    db.commit()
    record_audit(db, user, "VLAN_JOB_PUSH", "vlan", j.vlan_id, details=f"job {j.id}, {fresh['changes']} devices")
    _run(db, j, user, was)
    return _job_out(j)


@router.post("/jobs/{jid}/rollback")
def rollback(jid: int, data: ConfirmIn, db: Session = Depends(get_db), user=Depends(require_permission("vlan.push"))):
    j = db.get(VlanJob, jid)
    _guard(db, j, data, user)
    if j.status not in ("done", "failed", "verify_failed", "running"):
        raise HTTPException(400, "Only a pushed change can be rolled back")
    _same_devices(db, j)
    was = _claim(db, VlanJob, j, ("done", "failed", "verify_failed", "running"))
    record_audit(db, user, "VLAN_JOB_ROLLBACK", "vlan", j.vlan_id, details=f"job {j.id}")
    _run(db, j, user, was, rollback=True)
    return _job_out(j)
