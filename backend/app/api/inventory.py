# Copyright (c) 2026 Justin Thomas. Licensed under the MIT License (see LICENSE).
# Network Config Manager™ and NCM™ are trademarks of Justin Thomas.

"""Inventory (model, software, serial, uptime), MAC / IP tracking, and the NCM server's own health."""
from collections import Counter, defaultdict
from datetime import date

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.deps import require_permission
from app.core.database import get_db
from app.models.device import Device
from app.services import configstate, nettables, serverhealth, vulns
from app.services import settings_store as store
from app.services.audit import record_audit
from app.services.inventory import device_rows

router = APIRouter()


def _vkey(v: str):
    """Sort key for software versions: numbers compare as numbers."""
    import re
    return [int(x) if x.isdigit() else x for x in re.split(r"(\d+)", v or "")]


@router.get("")
def inventory(db: Session = Depends(get_db), user=Depends(require_permission("devices.view"))):
    """One row per device: model, software version, serial number and uptime from the latest health
    check that read them, plus where NCM last saw them."""
    out = device_rows(db)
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
            "counts": {"devices": len(out), "with_facts": sum(1 for r in out if r["read_at"]), "with_serial": sum(1 for r in out if r["serial"]),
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


# ───────────────────────── saved configuration ─────────────────────────

@router.get("/config-state")
def config_state(db: Session = Depends(get_db), user=Depends(require_permission("backups.view"))):
    """Who last edited each device, and which devices have changes that a restart would lose."""
    return configstate.overview(db)


@router.put("/config-state/settings")
def config_state_settings(data: TablesSettings, db: Session = Depends(get_db), user=Depends(require_permission("health.manage"))):
    store.set(db, configstate.K_ENABLED, "1" if data.enabled else "0")
    record_audit(db, user, "CONFIG_STATE_SETTINGS", "system", "config-state", details=f"check saved configuration with backups: {data.enabled}")
    return {"enabled": data.enabled}


# ───────────────────────── vulnerabilities and end of support ─────────────────────────

class VulnSettings(BaseModel):
    enabled: bool | None = None
    api_key: str | None = Field(default=None, max_length=100)      # "" removes the key


class ModelSupport(BaseModel):
    vendor: str = Field(max_length=50)
    model: str = Field(min_length=1, max_length=150)
    until: date | None = None
    note: str = Field(default="", max_length=200)


@router.get("/vulns")
def vulnerabilities(db: Session = Depends(get_db), user=Depends(require_permission("devices.view"))):
    return vulns.view(db)


@router.get("/vulns/{key}")
def vulnerability_list(key: str, db: Session = Depends(get_db), user=Depends(require_permission("devices.view"))):
    d = vulns.detail(db, key)
    if not d:
        raise HTTPException(404, "Not checked yet")
    return d


@router.put("/vulns/settings")
def vulnerability_settings(data: VulnSettings, db: Session = Depends(get_db), user=Depends(require_permission("health.manage"))):
    if data.enabled is not None:
        store.set(db, vulns.K_ENABLED, "1" if data.enabled else "0")
        record_audit(db, user, "VULN_SETTINGS", "system", "vulns", details=f"online vulnerability check: {data.enabled}")
    if data.api_key is not None:
        store.set_secret(db, vulns.K_KEY, data.api_key.strip() or None)
        record_audit(db, user, "VULN_SETTINGS", "system", "vulns", details="NVD API key " + ("saved" if data.api_key.strip() else "removed"))
    return vulns.view(db)


@router.post("/vulns/refresh")
def vulnerability_refresh(db: Session = Depends(get_db), user=Depends(require_permission("health.run"))):
    if not vulns.enabled(db):
        raise HTTPException(400, "The online vulnerability check is turned off")
    if not vulns.versions(db):
        raise HTTPException(400, "No software versions to check yet. Run a health check first: it reads them.")
    try:
        st = vulns.refresh()
    except RuntimeError as exc:
        raise HTTPException(409, str(exc))
    record_audit(db, user, "VULN_REFRESH", "system", "vulns", details=f"{st.get('total')} software versions")
    return st


@router.put("/vulns/models")
def model_support(data: ModelSupport, db: Session = Depends(get_db), user=Depends(require_permission("health.manage"))):
    """End-of-support date of a hardware model, from the vendor's bulletin."""
    items, k = store.get_json(db, vulns.K_MODELS) or {}, vulns.model_key(data.vendor, data.model)
    items.pop(k, None)
    if data.until:
        items[k] = {"until": data.until.isoformat(), "note": data.note.strip()}
    store.set_json(db, vulns.K_MODELS, items)
    record_audit(db, user, "MODEL_SUPPORT", "system", data.model, details=f"end of support: {data.until or 'removed'}")
    return vulns.view(db)
