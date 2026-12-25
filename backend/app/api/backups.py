# Copyright (c) 2026 Justin Thomas. Licensed under the MIT License (see LICENSE).
# Network Config Manager™ and NCM™ are trademarks of Justin Thomas.

from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import FileResponse, PlainTextResponse
from sqlalchemy.orm import Session

from app.api.deps import require_permission
from app.core.config import settings
from app.core.database import get_db
from app.models.device import Device
from app.models.backup import Backup
from app.services.backup import run_backup
from app.services.audit import record_audit
from app.services.diff import compare, quick_stats
from app.services import configstate, redact

router = APIRouter()


def _safe_backup_path(file_path: str | None) -> Path:
    if not file_path:
        raise HTTPException(404, "Backup file is not available")

    root = Path(settings.backup_root).resolve()
    path = Path(file_path).resolve()

    try:
        path.relative_to(root)
    except ValueError:
        raise HTTPException(400, "Invalid backup file path")

    if not path.exists() or not path.is_file():
        raise HTTPException(404, "Backup file is missing")

    return path


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace")


def _serialize(b: Backup, hostname: str):
    return {
        "id": b.id,
        "device_id": b.device_id,
        "hostname": hostname,
        "status": b.status,
        "file_path": b.file_path,
        "file_name": Path(b.file_path).name if b.file_path else None,
        "size_bytes": b.size_bytes,
        "sha256": b.sha256,
        "error": b.error,
        "gdrive_file_id": b.gdrive_file_id,
        "gdrive_synced_at": b.gdrive_synced_at.isoformat() if b.gdrive_synced_at else None,
        "onedrive_item_id": b.onedrive_item_id,
        "onedrive_synced_at": b.onedrive_synced_at.isoformat() if b.onedrive_synced_at else None,
        "created_at": b.created_at.isoformat() if b.created_at else None,
    }


@router.get("/")
def list_backups(device_id: int | None = None, status: str | None = None, limit: int = 100,
                 db: Session = Depends(get_db), user=Depends(require_permission("backups.view"))):
    limit = max(1, min(limit, 1000))
    query = db.query(Backup)
    if device_id is not None:
        query = query.filter(Backup.device_id == device_id)
    if status:
        query = query.filter(Backup.status == status.upper())

    rows = query.order_by(Backup.id.desc()).limit(limit).all()
    device_ids = {x.device_id for x in rows}
    devices = {
        x.id: x.hostname
        for x in db.query(Device).filter(Device.id.in_(device_ids)).all()
    } if device_ids else {}
    return [_serialize(b, devices.get(b.device_id, f"Device {b.device_id}")) for b in rows]


@router.get("/diff")
def backup_diff(backup_a: int, backup_b: int,
                ignore_whitespace: bool = False,
                ignore_volatile: bool = True,
                cross_device: bool = False,
                masked: bool | None = None,
                db: Session = Depends(get_db),
                user=Depends(require_permission("backups.diff"))):
    if backup_a == backup_b:
        raise HTTPException(400, "Select two different backups")

    a = db.query(Backup).filter(Backup.id == backup_a).first()
    b = db.query(Backup).filter(Backup.id == backup_b).first()

    if not a or not b:
        raise HTTPException(404, "One or both backups were not found")
    if a.status != "SUCCESS" or b.status != "SUCCESS":
        raise HTTPException(400, "Only successful backups can be compared")
    if a.device_id != b.device_id and not cross_device:
        raise HTTPException(400, "Backups belong to different devices. Turn on 'Compare across devices' to continue.")

    path_a = _safe_backup_path(a.file_path)
    path_b = _safe_backup_path(b.file_path)
    hosts = {d.id: d.hostname for d in db.query(Device).filter(Device.id.in_({a.device_id, b.device_id})).all()}

    hide = redact.must_mask(user, masked)
    text_a, text_b = _read(path_a), _read(path_b)
    if hide:
        text_a, text_b = redact.mask(text_a), redact.mask(text_b)
    result = compare(
        text_a, text_b,
        ignore_whitespace=ignore_whitespace, ignore_volatile=ignore_volatile,
        label_a=f"#{a.id} {hosts.get(a.device_id, '')} ({path_a.name})",
        label_b=f"#{b.id} {hosts.get(b.device_id, '')} ({path_b.name})",
    )
    result.update({
        "backup_a": _serialize(a, hosts.get(a.device_id, f"Device {a.device_id}")),
        "backup_b": _serialize(b, hosts.get(b.device_id, f"Device {b.device_id}")),
        "device_id": a.device_id,
        "masked": hide,
    })
    return result


@router.get("/changes")
def change_timeline(device_id: int, limit: int = 30, ignore_volatile: bool = True,
                    db: Session = Depends(get_db), user=Depends(require_permission("backups.diff"))):
    """Each successful backup with how much it changed versus the backup before it."""
    limit = max(2, min(limit, 100))
    rows = (
        db.query(Backup)
        .filter(Backup.device_id == device_id, Backup.status == "SUCCESS")
        .order_by(Backup.id.desc())
        .limit(limit + 1)
        .all()
    )[::-1]
    out, prev_text, prev = [], None, None
    for b in rows:
        try:
            text = _read(_safe_backup_path(b.file_path))
        except HTTPException:
            text = None
        entry = {"id": b.id, "created_at": b.created_at.isoformat() if b.created_at else None,
                 "size_bytes": b.size_bytes, "previous_id": prev.id if prev else None,
                 "added": None, "removed": None, "changed": None, "missing": text is None,
                 **{k: v for k, v in configstate.load(b.state).items() if k in ("by", "at", "unsaved")}}
        if text is not None and prev_text is not None:
            added, removed = quick_stats(prev_text, text, ignore_volatile)
            entry.update(added=added, removed=removed, changed=bool(added or removed))
        out.append(entry)
        if text is not None:
            prev_text, prev = text, b
    if len(out) > limit:
        out = out[1:]
    return out[::-1]


MAX_SEARCH_HITS = 40


@router.get("/search")
def search_configs(q: str, device_id: int | None = None, db: Session = Depends(get_db),
                   user=Depends(require_permission("backups.view"))):
    """Find text in the latest successful backup of every device (plain text, not case-sensitive).

    Each hit carries the line number and the section it belongs to (the nearest
    line above it with no indent, such as 'interface GE1/0/1'). Users who may not
    see secrets search the masked text, so a secret cannot be found by guessing it.
    """
    needle = " ".join((q or "").split()).lower()
    if len(needle) < 2 or len(needle) > 200:
        raise HTTPException(400, "Type between 2 and 200 characters")
    from sqlalchemy import func
    latest = db.query(Backup.device_id, func.max(Backup.id).label("bid")).filter(Backup.status == "SUCCESS")
    if device_id is not None:
        latest = latest.filter(Backup.device_id == device_id)
    latest = latest.group_by(Backup.device_id).all()
    devices = {d.id: d for d in db.query(Device).all()}
    hide = redact.must_mask(user, None)
    results, total = [], 0
    for dev_id, bid in latest:
        b = db.get(Backup, bid)
        try:
            text = _read(_safe_backup_path(b.file_path))
        except HTTPException:
            continue
        if hide:
            text = redact.mask(text)
        hits, section = [], None
        for no, line in enumerate(text.splitlines(), 1):
            if line and not line[0].isspace() and not line.lstrip().startswith(("!", "#")):
                section = line.strip()
            if needle in " ".join(line.split()).lower():
                hits.append({"line": no, "text": line.rstrip()[:300],
                             "section": section if section and section != line.strip() else None})
        if hits:
            total += len(hits)
            d = devices.get(dev_id)
            results.append({"device_id": dev_id, "hostname": d.hostname if d else f"Device {dev_id}",
                            "vendor": d.vendor if d else None, "site": d.site if d else None,
                            "backup_id": bid, "taken": b.created_at.isoformat() if b.created_at else None,
                            "count": len(hits), "hits": hits[:MAX_SEARCH_HITS]})
    results.sort(key=lambda r: r["hostname"].lower())
    return {"query": q, "devices_searched": len(latest), "devices_matched": len(results),
            "total_hits": total, "masked": hide, "results": results}


@router.get("/{backup_id}/view", response_class=PlainTextResponse)
def view_backup(backup_id: int, masked: bool | None = None, db: Session = Depends(get_db),
                user=Depends(require_permission("backups.view"))):
    """The backup text. Secrets are hidden unless the user may download backups and asks for them."""
    backup = db.query(Backup).filter(Backup.id == backup_id).first()
    if not backup:
        raise HTTPException(404, "Backup not found")
    if backup.status != "SUCCESS":
        raise HTTPException(404, "Only successful backups can be viewed")
    text, hidden = redact.for_user(_read(_safe_backup_path(backup.file_path)), user, masked)
    if not hidden:
        record_audit(db, user, "BACKUP_VIEW", "backup", backup_id, details="with secrets")
    prev = (db.query(Backup.id).filter(Backup.device_id == backup.device_id, Backup.status == "SUCCESS",
                                       Backup.id < backup.id).order_by(Backup.id.desc()).first())
    nxt = (db.query(Backup.id).filter(Backup.device_id == backup.device_id, Backup.status == "SUCCESS",
                                      Backup.id > backup.id).order_by(Backup.id.asc()).first())
    return PlainTextResponse(text, headers={
        redact.MASK_HEADER: "1" if hidden else "0",
        "X-NCM-Can-Reveal": "1" if redact.can_reveal(user) else "0",
        "X-NCM-Prev": str(prev[0]) if prev else "", "X-NCM-Next": str(nxt[0]) if nxt else "",
        "X-NCM-Device": str(backup.device_id),
        "X-NCM-Taken": backup.created_at.isoformat() if backup.created_at else ""})


@router.get("/{backup_id}/download")
def download_backup(backup_id: int, db: Session = Depends(get_db),
                    user=Depends(require_permission("backups.download"))):
    backup = db.query(Backup).filter(Backup.id == backup_id).first()
    if not backup:
        raise HTTPException(404, "Backup not found")
    if backup.status != "SUCCESS":
        raise HTTPException(404, "Backup file is not available")
    device = db.query(Device).filter(Device.id == backup.device_id).first()
    path = _safe_backup_path(backup.file_path)
    name = f"{device.hostname}_{path.name}" if device else path.name
    record_audit(db, user, "BACKUP_DOWNLOAD", "backup", backup_id, details=name)
    return FileResponse(path=str(path), filename=name, media_type="text/plain")


@router.delete("/{backup_id}")
def delete_backup(backup_id: int, db: Session = Depends(get_db),
                  user=Depends(require_permission("backups.delete"))):
    backup = db.query(Backup).filter(Backup.id == backup_id).first()
    if not backup:
        raise HTTPException(404, "Backup not found")
    if backup.file_path:
        try:
            path = _safe_backup_path(backup.file_path)
            path.unlink()
        except HTTPException:
            pass
    db.delete(backup)
    db.commit()
    record_audit(db, user, "BACKUP_DELETE", "backup", backup_id)
    return {"success": True}


@router.post("/{device_id}/run")
def backup_now(device_id: int, db: Session = Depends(get_db),
               user=Depends(require_permission("backups.run"))):
    device = db.query(Device).filter(Device.id == device_id).first()
    if not device:
        raise HTTPException(404, "Device not found")
    if not device.enabled:
        raise HTTPException(400, "Device is disabled")

    result = run_backup(device, db)
    record_audit(db, user, "BACKUP_RUN", "device", device.id,
                 status="SUCCESS" if result.get("success") else "FAILED",
                 details=result.get("error") or result.get("file_path"))
    return result


# ───────────────────────── bulk: many devices in parallel ─────────────────────────

from pydantic import BaseModel as _BM, Field as _F  # noqa: E402


class BulkIn(_BM):
    device_ids: list[int] | None = _F(default=None, max_length=5000)
    site: str | None = _F(default=None, max_length=100)


@router.post("/run-all")
def run_all(data: BulkIn, db: Session = Depends(get_db), user=Depends(require_permission("backups.run"))):
    """Back up every enabled device (or the given ones / one site) with a pool of parallel SSH sessions."""
    from app.services import bulk
    q = db.query(Device).filter(Device.enabled.is_(True))
    if data.device_ids:
        q = q.filter(Device.id.in_(data.device_ids))
    if data.site:
        q = q.filter(Device.site == data.site)
    ids = [d.id for d in q.order_by(Device.id).all()]
    if not ids:
        raise HTTPException(400, "No enabled devices to back up")
    run = bulk.start(ids, user.username)
    record_audit(db, user, "BACKUP_RUN_ALL", "device", "bulk", details=f"{run['total']} devices, {run['workers']} at a time")
    return {k: v for k, v in run.items() if k != "results"}


@router.get("/run-all/current")
def run_all_current(user=Depends(require_permission("backups.view"))):
    from app.services import bulk
    r = bulk.current()
    return {k: v for k, v in r.items() if k != "results"} if r else {}


@router.get("/run-all/{run_id}")
def run_all_status(run_id: str, user=Depends(require_permission("backups.view"))):
    from app.services import bulk
    r = bulk.get(run_id)
    if not r:
        raise HTTPException(404, "Run not found")
    return r

