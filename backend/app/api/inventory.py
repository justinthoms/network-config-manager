# Copyright (c) 2026 Justin Thomas. Licensed under the MIT License (see LICENSE).
# Network Config Manager™ and NCM™ are trademarks of Justin Thomas.

"""Inventory (model, software, serial, uptime), MAC / IP tracking, and the NCM server's own health."""
import json
from collections import Counter, defaultdict

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.api.deps import require_permission
from app.core.database import get_db
from app.models.backup import Backup
from app.models.device import Device
from app.models.health import HealthCheck
from app.services import nettables, serverhealth
from app.services import settings_store as store
from app.services.audit import record_audit

router = APIRouter()


def _vkey(v: str):
    """Sort key for software versions: numbers compare as numbers."""
    import re
    return [int(x) if x.isdigit() else x for x in re.split(r"(\d+)", v or "")]


@router.get("")
def inventory(db: Session = Depends(get_db), user=Depends(require_permission("devices.view"))):
    """One row per device: model, software version, serial number and uptime from the latest health
    check that read them, plus where NCM last saw them."""
    devs = db.query(Device).order_by(Device.site, Device.hostname).all()
    # newest check per device that has facts (a failed check has none)
    facts, checked = {}, {}
    rows = (db.query(HealthCheck.device_id, HealthCheck.summary, HealthCheck.created_at, HealthCheck.status)
            .filter(HealthCheck.status != "failed").order_by(HealthCheck.id.desc()))
    for did, summary, at, _st in rows:
        if did in facts:
            continue
        try:
            f = (json.loads(summary or "{}") or {}).get("facts") or {}
        except ValueError:
            f = {}
        if f:
            facts[did], checked[did] = f, at
    last_bk = dict(db.query(Backup.device_id, func.max(Backup.created_at)).filter(Backup.status == "SUCCESS")
                   .group_by(Backup.device_id).all())
    out = []
    for d in devs:
        f = facts.get(d.id, {})
        out.append({"id": d.id, "hostname": d.hostname, "vendor": d.vendor, "site": d.site, "ip": d.management_ip,
                    "enabled": d.enabled, "model": f.get("model") or d.model, "version": f.get("version"),
                    "serial": f.get("serial"), "uptime": f.get("uptime"),
                    "read_at": checked[d.id].isoformat() if d.id in checked else None,
                    "last_backup_at": last_bk[d.id].isoformat() if last_bk.get(d.id) else None})
    # software in use per vendor + model; a device on another version than the newest is flagged
    groups = defaultdict(list)
    for r in out:
        if r["version"]:
            groups[(r["vendor"], (r["model"] or "").strip() or "?")].append(r)
    models = []
    for (vendor, model), rs in sorted(groups.items(), key=lambda g: (-len(g[1]), g[0])):
        c = Counter(r["version"] for r in rs)
        newest = max(c, key=_vkey)
        for r in rs:
            r["older"] = r["version"] != newest
            r["newest_for_model"] = newest
        models.append({"vendor": vendor, "model": model, "devices": len(rs), "newest": newest,
                       "versions": [{"version": v, "devices": n} for v, n in sorted(c.items(), key=lambda x: _vkey(x[0]), reverse=True)]})
    return {"devices": out, "models": models,
            "counts": {"devices": len(out), "with_facts": len(facts), "with_serial": sum(1 for r in out if r["serial"]),
                       "older": sum(1 for r in out if r.get("older")), "models": len(models)}}


@router.get("/find")
def find(q: str = Query(min_length=2, max_length=60), db: Session = Depends(get_db), user=Depends(require_permission("devices.view"))):
    return nettables.search(db, q)


@router.get("/tables")
def tables(db: Session = Depends(get_db), user=Depends(require_permission("devices.view"))):
    return {**nettables.stats(db), "enabled": nettables.enabled(db)}


class TablesSettings(BaseModel):
    enabled: bool


@router.put("/tables/settings")
def tables_settings(data: TablesSettings, db: Session = Depends(get_db), user=Depends(require_permission("health.manage"))):
    store.set(db, nettables.K_ENABLED, "1" if data.enabled else "0")
    record_audit(db, user, "TABLES_SETTINGS", "system", "tables", details=f"read MAC/ARP tables with health checks: {data.enabled}")
    return {**nettables.stats(db), "enabled": data.enabled}


@router.post("/tables/refresh")
def tables_refresh(db: Session = Depends(get_db), user=Depends(require_permission("health.run"))):
    ids = [d.id for d in db.query(Device).filter(Device.enabled.is_(True)) if any(nettables.commands_for(d.vendor))]
    if not ids:
        raise HTTPException(400, "No enabled device whose MAC/ARP tables NCM can read")
    try:
        st = nettables.refresh_all(ids)
    except RuntimeError as exc:
        raise HTTPException(409, str(exc))
    record_audit(db, user, "TABLES_REFRESH", "system", "tables", details=f"{len(ids)} devices")
    return st


@router.get("/server")
def server(user=Depends(require_permission("system.view"))):
    """CPU, memory and storage of the server NCM runs on."""
    return serverhealth.view(show_paths=user.role == "super_admin")
