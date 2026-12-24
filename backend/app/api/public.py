# Copyright (c) 2026 Justin Thomas. Licensed under the MIT License (see LICENSE).
# Network Config Manager™ and NCM™ are trademarks of Justin Thomas.

"""Read-only API for other applications: /api/v1, with an NCM API key.

Every route is GET. Nothing here changes NCM or any device.
    curl -H "Authorization: Bearer ncm_…" https://ncm.example/api/v1/devices?q=core
"""
import json

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import PlainTextResponse
from sqlalchemy import func, or_
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.models.backup import Backup
from app.models.device import Device
from app.services import apikeys
from app.services.audit import record_audit

router = APIRouter()


def _raw_key(request: Request):
    auth = request.headers.get("authorization") or ""
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    return (request.headers.get("x-api-key") or "").strip() or None


def api_key(scope: str | None = None):
    def dep(request: Request, db: Session = Depends(get_db)):
        if request.method not in ("GET", "HEAD"):
            raise HTTPException(405, "The NCM API is read-only")
        try:
            k = apikeys.authenticate(db, _raw_key(request), request.client.host if request.client else None)
        except apikeys.ApiError as e:
            raise HTTPException(e.status, e.msg)
        scopes = json.loads(k.scopes or "[]")
        if scope and scope not in scopes:
            raise HTTPException(403, f"This API key has no '{scope}' scope")
        request.state.api_key = k
        return k
    return dep


def _device(db, ref: str) -> Device:
    d = db.get(Device, int(ref)) if ref.isdigit() else None
    d = d or db.query(Device).filter(func.lower(Device.hostname) == ref.lower()).first()
    if not d:
        raise HTTPException(404, f"No device '{ref}'")
    return d


def _dev(d: Device, last=None) -> dict:
    return {"id": d.id, "hostname": d.hostname, "ip": d.management_ip, "vendor": d.vendor, "model": d.model,
            "site": d.site, "enabled": d.enabled,
            "last_backup": {"id": last.id, "at": last.created_at.isoformat() if last.created_at else None,
                            "status": last.status} if last else None}


def _last(db, device_id, ok=False):
    q = db.query(Backup).filter(Backup.device_id == device_id)
    if ok:
        q = q.filter(Backup.status == "SUCCESS")
    return q.order_by(Backup.id.desc()).first()


@router.get("")
def root(k=Depends(api_key())):
    from app.version import __version__
    return {"ncm": __version__, "key": k.name, "scopes": json.loads(k.scopes), "secrets": k.secrets, "read_only": True,
            "routes": ["/api/v1/devices", "/api/v1/devices/{id or hostname}", "/api/v1/devices/{ref}/config",
                       "/api/v1/devices/{ref}/backups", "/api/v1/devices/{ref}/changes", "/api/v1/backups/{id}/config",
                       "/api/v1/diff?a={backup}&b={backup}", "/api/v1/search?q=", "/api/v1/devices/{ref}/health",
                       "/api/v1/health", "/api/v1/inventory", "/api/v1/find?q={mac or ip}"]}


@router.get("/devices")
def devices(q: str | None = Query(default=None, max_length=100), site: str | None = None, vendor: str | None = None,
            limit: int = Query(default=500, ge=1, le=5000), db: Session = Depends(get_db), k=Depends(api_key("devices"))):
    """Devices, optionally filtered: q matches hostname, IP or model (part of it), case-insensitive."""
    query = db.query(Device)
    if q:
        like = f"%{q.strip().lower()}%"
        query = query.filter(or_(func.lower(Device.hostname).like(like), Device.management_ip.like(like),
                                 func.lower(Device.model).like(like)))
    if site:
        query = query.filter(func.lower(Device.site) == site.lower())
    if vendor:
        query = query.filter(Device.vendor == vendor.lower())
    devs = query.order_by(Device.hostname).limit(limit).all()
    last = {}
    if devs:
        ids = (db.query(func.max(Backup.id)).filter(Backup.device_id.in_([d.id for d in devs])).group_by(Backup.device_id))
        last = {b.device_id: b for b in db.query(Backup).filter(Backup.id.in_([i for (i,) in ids]))}
    return {"count": len(devs), "devices": [_dev(d, last.get(d.id)) for d in devs]}


@router.get("/devices/{ref}")
def device(ref: str, db: Session = Depends(get_db), k=Depends(api_key("devices"))):
    d = _device(db, ref)
    return _dev(d, _last(db, d.id))


def _audit(db, k, request, ref, what):
    record_audit(db, apikeys.principal(k), "API_CONFIG_READ", "backup", ref,
                 details=f"{what}; key {k.name} ({k.prefix}…){'; with secrets' if k.secrets else ''}",
                 source_ip=request.client.host if request.client else None)


def _config_text(db, b: Backup, k, request) -> tuple[str, bool]:
    from app.api.backups import _read, _safe_backup_path
    from app.services import redact
    text = _read(_safe_backup_path(b.file_path))
    hidden = not k.secrets
    if hidden:
        text = redact.mask(text)
    _audit(db, k, request, b.id, "config")
    return text, hidden


def _config_response(db, b, d, k, request, fmt):
    text, hidden = _config_text(db, b, k, request)
    meta = {"device_id": d.id, "hostname": d.hostname, "backup_id": b.id,
            "taken": b.created_at.isoformat() if b.created_at else None, "masked": hidden}
    if fmt == "json":
        return {**meta, "config": text}
    return PlainTextResponse(text, headers={"X-NCM-Backup": str(b.id), "X-NCM-Taken": meta["taken"] or "",
                                            "X-NCM-Masked": "1" if hidden else "0"})


@router.get("/devices/{ref}/config")
def device_config(ref: str, request: Request, format: str = Query(default="text", pattern="^(text|json)$"),
                  db: Session = Depends(get_db), k=Depends(api_key("configs"))):
    """The latest successful backup of the device. Passwords and keys are hidden unless the key may see them."""
    d = _device(db, ref)
    b = _last(db, d.id, ok=True)
    if not b:
        raise HTTPException(404, f"No successful backup of {d.hostname}")
    return _config_response(db, b, d, k, request, format)


@router.get("/backups/{backup_id}/config")
def backup_config(backup_id: int, request: Request, format: str = Query(default="text", pattern="^(text|json)$"),
                  db: Session = Depends(get_db), k=Depends(api_key("configs"))):
    b = db.get(Backup, backup_id)
    if not b or b.status != "SUCCESS":
        raise HTTPException(404, "Backup not found")
    return _config_response(db, b, db.get(Device, b.device_id), k, request, format)


@router.get("/devices/{ref}/backups")
def device_backups(ref: str, limit: int = Query(default=30, ge=1, le=500), db: Session = Depends(get_db),
                   k=Depends(api_key("configs"))):
    d = _device(db, ref)
    rows = db.query(Backup).filter(Backup.device_id == d.id).order_by(Backup.id.desc()).limit(limit).all()
    return {"device_id": d.id, "hostname": d.hostname,
            "backups": [{"id": b.id, "status": b.status, "at": b.created_at.isoformat() if b.created_at else None,
                         "size_bytes": b.size_bytes, "error": b.error} for b in rows]}


@router.get("/devices/{ref}/changes")
def device_changes(ref: str, limit: int = Query(default=30, ge=2, le=100), db: Session = Depends(get_db),
                   k=Depends(api_key("configs"))):
    """Each backup with how many lines changed against the one before it."""
    from app.api.backups import change_timeline
    d = _device(db, ref)
    return {"device_id": d.id, "hostname": d.hostname,
            "changes": change_timeline(device_id=d.id, limit=limit, ignore_volatile=True, db=db, user=apikeys.principal(k))}


@router.get("/diff")
def diff(a: int, b: int, request: Request, db: Session = Depends(get_db), k=Depends(api_key("configs"))):
    """Unified diff between two backups of the same device."""
    from app.api.backups import backup_diff
    r = backup_diff(backup_a=a, backup_b=b, ignore_whitespace=False, ignore_volatile=True, cross_device=False,
                    masked=not k.secrets, db=db, user=apikeys.principal(k))
    _audit(db, k, request, f"{a}..{b}", "diff")
    return {"device_id": r["device_id"], "backup_a": r["backup_a"]["id"], "backup_b": r["backup_b"]["id"],
            "masked": r["masked"], "stats": r.get("stats"), "diff": r["lines"]}


@router.get("/search")
def search(request: Request, q: str = Query(min_length=2, max_length=200), device: str | None = None, db: Session = Depends(get_db),
           k=Depends(api_key("configs"))):
    """Find text in the latest configuration of every device (or one)."""
    from app.api.backups import search_configs
    did = _device(db, device).id if device else None
    _audit(db, k, request, device or "all", "search")
    return search_configs(q=q, device_id=did, db=db, user=apikeys.principal(k))


def _health(row, d):
    from app.services import health
    h = health._serialize(row, d.hostname)
    return {x: h[x] for x in ("status", "cpu", "memory", "issues", "facts", "interfaces", "error", "created_at")}


@router.get("/health")
def health_all(db: Session = Depends(get_db), k=Depends(api_key("health"))):
    from app.api.health import _latest_map
    latest = _latest_map(db)
    out, counts = [], {"ok": 0, "warning": 0, "critical": 0, "failed": 0, "never": 0}
    for d in db.query(Device).order_by(Device.hostname):
        row = latest.get(d.id)
        counts[row.status if row else "never"] += 1
        out.append({"device_id": d.id, "hostname": d.hostname, "site": d.site,
                    "health": _health(row, d) if row else None})
    return {"counts": counts, "devices": out}


@router.get("/devices/{ref}/health")
def device_health(ref: str, db: Session = Depends(get_db), k=Depends(api_key("health"))):
    from app.models.health import HealthCheck
    d = _device(db, ref)
    row = db.query(HealthCheck).filter(HealthCheck.device_id == d.id).order_by(HealthCheck.id.desc()).first()
    return {"device_id": d.id, "hostname": d.hostname, "health": _health(row, d) if row else None}


@router.get("/inventory")
def inventory(db: Session = Depends(get_db), k=Depends(api_key("inventory"))):
    from app.api.inventory import inventory as inv
    return inv(db=db, user=apikeys.principal(k))


@router.get("/find")
def find(q: str = Query(min_length=2, max_length=60), db: Session = Depends(get_db), k=Depends(api_key("inventory"))):
    """Where is this MAC or IP connected?"""
    from app.services import nettables
    return nettables.search(db, q)
