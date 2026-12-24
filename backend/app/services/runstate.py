# Copyright (c) 2026 Justin Thomas. Licensed under the MIT License (see LICENSE).
# Network Config Manager™ and NCM™ are trademarks of Justin Thomas.

"""Share the progress of a background run between worker processes.

With 'uvicorn --workers N' the page's next poll can reach another process than the
one doing the work. The working process writes its progress to the database (at most
every 1.5 s); the others read it there. A run that stopped reporting is dead: its
process was restarted.
"""
from __future__ import annotations

import logging
import threading
import time

logger = logging.getLogger("ncm.runstate")
STALE = 60
_HEARTBEAT = 1.5
_wlock = threading.Lock()


def _key(kind: str) -> str:
    return f"run.{kind}"


def _write(kind: str, run: dict):
    from app.core.database import SessionLocal
    from app.services import settings_store as store
    db = SessionLocal()
    try:
        store.set_json(db, _key(kind), {**run, "beat": time.time()})
    except Exception as exc:                      # progress only: the run itself goes on
        logger.info("run state %s: %s", kind, exc)
        db.rollback()
    finally:
        db.close()


def load(kind: str, run_id: str | None = None) -> dict | None:
    from app.core.database import SessionLocal
    from app.services import settings_store as store
    db = SessionLocal()
    try:
        r = store.get_json(db, _key(kind))
    finally:
        db.close()
    if not r or (run_id and r.get("id") != run_id):
        return None
    beat = r.pop("beat", 0)
    if not r.get("finished_at") and time.time() - beat > STALE:
        from app.core.timeutil import utcnow
        r["finished_at"], r["interrupted"] = utcnow().isoformat(), True
    return r


def running(kind: str) -> dict | None:
    r = load(kind)
    return r if r and not r.get("finished_at") else None


def flush(kind: str, snapshot) -> dict:
    with _wlock:                                  # an older snapshot never overwrites a newer one
        r = snapshot()
        _write(kind, r)
    return r


def publish(kind: str, snapshot):
    """Write snapshot() now and then regularly until it says finished_at."""
    first = flush(kind, snapshot)

    def loop():
        while True:
            time.sleep(_HEARTBEAT)
            r = flush(kind, snapshot)
            if r.get("finished_at"):
                return
    if not first.get("finished_at"):
        threading.Thread(target=loop, name=f"ncm-run-{kind}", daemon=True).start()
