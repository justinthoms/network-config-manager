# Copyright (c) 2026 Justin Thomas. Licensed under the MIT License (see LICENSE).
# Network Config Manager™ and NCM™ are trademarks of Justin Thomas.

"""Change the login NCM uses for many devices at once (after a password rotation).

Two modes:
- verify: log in to each device with the new username/password first and save them
  only where the login works; devices that fail keep their old login.
- save:   save the new login on every matched device without testing.

NCM only changes what it stores. It does not change the user or password on the
devices themselves. One run at a time; the page polls its progress. The new password
is held encrypted in memory for the run and is never returned or logged.
"""
from __future__ import annotations

import logging
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from types import SimpleNamespace

from app.core.crypto import encrypt_secret
from app.core.timeutil import utcnow

logger = logging.getLogger("ncm.credentials")
_runs: dict[str, dict] = {}
_lock = threading.Lock()
WORKERS = 16


def _test(device_id: int, username: str | None, pw_enc: str | None) -> tuple[bool, str]:
    """Try the new login without touching the stored one."""
    from app.core.database import SessionLocal
    from app.models.device import Device
    from app.services.network import test_connection
    db = SessionLocal()
    try:
        d = db.get(Device, device_id)
        if not d:
            return False, "device not found"
        probe = SimpleNamespace(**{c.name: getattr(d, c.name) for c in Device.__table__.columns})
        if username:
            probe.username = username
        if pw_enc:
            probe.password_encrypted = pw_enc
        r = test_connection(probe)
        return bool(r.get("success")), (r.get("message") or "")[:300]
    finally:
        db.close()


def _save(device_id: int, username: str | None, pw_enc: str | None) -> str:
    from app.core.database import SessionLocal
    from app.models.device import Device
    db = SessionLocal()
    try:
        d = db.get(Device, device_id)
        if not d:
            return "?"
        if username:
            d.username = username
        if pw_enc:
            d.password_encrypted = pw_enc
        db.commit()
        return d.hostname
    finally:
        db.close()


def _one(dev: dict, username: str | None, pw_enc: str | None, verify: bool) -> dict:
    t0 = time.monotonic()
    res = {"device_id": dev["id"], "hostname": dev["hostname"], "site": dev["site"], "status": "updated", "message": ""}
    try:
        if verify:
            ok, msg = _test(dev["id"], username, pw_enc)
            if not ok:
                res.update(status="kept", message=msg or "login failed", reason=_reason(msg))
                return res
            res["message"] = "login works"
        _save(dev["id"], username, pw_enc)
    except Exception as exc:
        res.update(status="kept", message=f"{type(exc).__name__}: {exc}"[:300], reason="Error")
    finally:
        res["seconds"] = round(time.monotonic() - t0, 1)
    return res


def _reason(msg: str) -> str:
    m = (msg or "").lower()
    if "ssh key" in m and "changed" in m:
        return "SSH key changed"
    if "authentication" in m or "auth" in m and "fail" in m or "password" in m or "permission denied" in m:
        return "New login rejected"
    if "timeout" in m or "tcp connection" in m or "unreachable" in m or "refused" in m or "no route" in m:
        return "Device not reachable"
    return "Login test failed"


def start(devices: list[dict], username: str | None, password: str | None, verify: bool, user: str | None) -> dict:
    from app.services import runstate
    if runstate.running("credentials"):              # also one started by another worker process
        raise RuntimeError("A credential change is already running. Wait for it to finish.")
    pw_enc = encrypt_secret(password) if password else None
    with _lock:
        if any(not r["finished_at"] for r in _runs.values()):
            raise RuntimeError("A credential change is already running. Wait for it to finish.")
        run = {"id": uuid.uuid4().hex[:12], "total": len(devices), "done": 0, "updated": 0, "kept": 0,
               "verify": verify, "username": username, "password_changed": bool(password),
               "workers": min(WORKERS, max(1, len(devices))), "started_at": utcnow().isoformat(),
               "finished_at": None, "seconds": 0, "by": user, "results": []}
        _runs[run["id"]] = run
        for old in [k for k, v in _runs.items() if v["finished_at"]][:-5]:
            _runs.pop(old, None)
    runstate.publish("credentials", lambda: get(run["id"]) or run)

    def work():
        t0 = time.monotonic()
        with ThreadPoolExecutor(max_workers=run["workers"], thread_name_prefix="ncm-cred") as ex:
            for f in as_completed([ex.submit(_one, d, username, pw_enc, verify) for d in devices]):
                r = f.result()
                with _lock:
                    run["done"] += 1
                    run[r["status"]] += 1
                    run["results"].append(r)
                    run["seconds"] = round(time.monotonic() - t0, 1)
        with _lock:
            run["finished_at"] = utcnow().isoformat()
            run["seconds"] = round(time.monotonic() - t0, 1)
        runstate.flush("credentials", lambda: get(run["id"]) or run)
        logger.info("Credential change %s: %s updated, %s kept (verify=%s)", run["id"], run["updated"], run["kept"], verify)

    threading.Thread(target=work, name="ncm-cred-" + run["id"], daemon=True).start()
    return run


def get(run_id: str) -> dict | None:
    with _lock:
        r = _runs.get(run_id)
        if r:
            return dict(r, results=list(r["results"]))
    from app.services import runstate
    return runstate.load("credentials", run_id)
