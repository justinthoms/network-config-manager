# Copyright (c) 2026 Justin Thomas. Licensed under the MIT License (see LICENSE).
# Network Config Manager™ and NCM™ are trademarks of Justin Thomas.

"""Back up many devices at once: a pool of parallel SSH sessions on the server.

One run at a time; the web page polls its progress. Each worker uses its own
database session, so the pool size (BACKUP_CONCURRENCY) is the number of
devices being backed up at the same moment.
"""
from __future__ import annotations

import logging
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed

from app.core.config import settings
from app.core.timeutil import utcnow

logger = logging.getLogger("ncm.bulk")
_runs: dict[str, dict] = {}
_lock = threading.Lock()


def concurrency() -> int:
    return max(1, min(int(settings.backup_concurrency or 16), 64))


def _one(device_id: int) -> dict:
    from app.core.database import SessionLocal
    from app.models.device import Device
    from app.services.backup import run_backup
    db = SessionLocal()
    t0 = time.monotonic()
    try:
        d = db.get(Device, device_id)
        if not d:
            return {"device_id": device_id, "hostname": "?", "success": False, "error": "device not found"}
        r = run_backup(d, db)
        from app.services import alerts
        alerts.after_backup(db, d, r)
        return {"device_id": d.id, "hostname": d.hostname, "success": bool(r.get("success")), "changed": r.get("changed"),
                "error": (r.get("error") or "")[:300] or None, "seconds": round(time.monotonic() - t0, 1)}
    except Exception as exc:
        return {"device_id": device_id, "hostname": "?", "success": False, "error": f"{type(exc).__name__}: {exc}"[:300],
                "seconds": round(time.monotonic() - t0, 1)}
    finally:
        db.close()


def current() -> dict | None:
    with _lock:
        for r in _runs.values():
            if not r["finished_at"]:
                return dict(r, results=list(r["results"]))
    from app.services import runstate
    return runstate.running("backup")                # one started by another worker process


def start(device_ids: list[int], user: str | None = None) -> dict:
    from app.services import runstate
    other = runstate.running("backup")
    if other and other["id"] not in _runs:
        return other
    with _lock:
        running = next((r for r in _runs.values() if not r["finished_at"]), None)
        if running:
            return running
        run = {"id": uuid.uuid4().hex[:12], "total": len(device_ids), "done": 0, "ok": 0, "failed": 0, "changed": 0,
               "workers": min(concurrency(), max(1, len(device_ids))), "started_at": utcnow().isoformat(),
               "finished_at": None, "seconds": 0, "by": user, "results": []}
        _runs[run["id"]] = run
        for old in [k for k, v in _runs.items() if v["finished_at"]][:-10]:   # keep the last few runs
            _runs.pop(old, None)
    runstate.publish("backup", lambda: get(run["id"]) or run)

    def work():
        t0 = time.monotonic()
        with ThreadPoolExecutor(max_workers=run["workers"], thread_name_prefix="ncm-backup") as ex:
            futs = [ex.submit(_one, i) for i in device_ids]
            for f in as_completed(futs):
                res = f.result()
                with _lock:
                    run["done"] += 1
                    run["ok" if res["success"] else "failed"] += 1
                    run["changed"] += 1 if res.get("changed") and res["success"] else 0
                    run["results"].append(res)
                    run["seconds"] = round(time.monotonic() - t0, 1)
        with _lock:
            run["finished_at"] = utcnow().isoformat()
            run["seconds"] = round(time.monotonic() - t0, 1)
        runstate.flush("backup", lambda: get(run["id"]) or run)
        logger.info("Bulk backup %s: %s ok, %s failed in %ss with %s workers", run["id"], run["ok"], run["failed"],
                    run["seconds"], run["workers"])

    threading.Thread(target=work, name="ncm-bulk-" + run["id"], daemon=True).start()
    return run


def get(run_id: str) -> dict | None:
    with _lock:
        r = _runs.get(run_id)
        if r:
            return dict(r, results=list(r["results"]))
    from app.services import runstate
    return runstate.load("backup", run_id)
