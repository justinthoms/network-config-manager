# Copyright (c) 2026 Justin Thomas. Licensed under the MIT License (see LICENSE).
# Network Config Manager™ and NCM™ are trademarks of Justin Thomas.

"""One row per device: model, software version, serial number and uptime from the latest health
check that read them."""
import json

from sqlalchemy import func

from app.models.backup import Backup
from app.models.device import Device
from app.models.health import HealthCheck


def device_rows(db) -> list[dict]:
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
    return out
