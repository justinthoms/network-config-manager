# Copyright (c) 2026 Justin Thomas. Licensed under the MIT License (see LICENSE).
# Network Config Manager™ and NCM™ are trademarks of Justin Thomas.

"""Telegram alerts.

Events are collected for a short time and sent as one message, so a night with 200 changed
devices is one message and not 200. A device that stays failed is reported once, and once
more when it works again. Messages hold hostnames, sites and short reasons, never
configuration text or passwords.
"""
from __future__ import annotations

import html
import logging
import re
import threading
import time

import httpx

from app.core.timeutil import utcnow
from app.services import settings_store as store

logger = logging.getLogger("ncm.alerts")
API = "https://api.telegram.org"
K_ON, K_TOKEN, K_CHATS, K_EVENTS, K_LAST = "alerts.enabled", "alerts.telegram_token", "alerts.telegram_chats", "alerts.events", "alerts.last"
COLLECT = 45                # seconds to collect events for one message
MAX_ROWS = 15               # devices listed per kind of event
MAX_TEXT = 3900             # Telegram takes 4096 characters

EVENTS = {                  # key: (heading, what the settings page says, on by default)
    "host_key": ("🔐 SSH key changed", "The SSH key of a device changed", True),
    "backup": ("🔴 Backup failed", "A backup failed, after all retries", True),
    "health": ("🚨 Device problem", "A health check is critical, or the device cannot be reached", True),
    "unsaved": ("💡 Configuration not saved", "A device has changes that a restart would lose", True),
    "change": ("✏️ Configuration changed", "A configuration changed", True),
    "ok": ("✅ Working again", "", True),
}
TOKEN_RE = re.compile(r"\d{5,20}:[A-Za-z0-9_-]{30,64}")
CHAT_RE = re.compile(r"-?\d{1,20}|@[A-Za-z0-9_]{4,40}")

# httpx logs each request address at INFO, and the address holds the bot token
logging.getLogger("httpx").setLevel(logging.WARNING)


class AlertError(RuntimeError):
    pass


def chosen(db) -> list[str]:
    v = store.get_json(db, K_EVENTS)
    return [e for e in v if e in EVENTS] if isinstance(v, list) else [k for k, e in EVENTS.items() if e[2] and k != "ok"]


def active(db) -> bool:
    return store.get(db, K_ON, "0") == "1" and bool(store.get(db, K_TOKEN)) and bool(store.get_json(db, K_CHATS))


def view(db) -> dict:
    return {"enabled": store.get(db, K_ON, "0") == "1", "has_token": bool(store.get(db, K_TOKEN)), "chats": store.get_json(db, K_CHATS) or [],
            "events": [{"id": k, "title": v[1], "on": k in chosen(db)} for k, v in EVENTS.items() if k != "ok"],
            "last": store.get_json(db, K_LAST), "collect_seconds": COLLECT}


# ───────────────────────── Telegram ─────────────────────────

def _call(token: str, method: str, body: dict | None = None):
    """One Bot API call. Errors never contain the address, which holds the token."""
    for attempt in range(3):
        try:
            r = httpx.post(f"{API}/bot{token}/{method}", json=body or {}, timeout=20)
            j = r.json()
        except httpx.HTTPError as exc:
            if attempt < 2:
                time.sleep(3)
                continue
            raise AlertError(f"NCM cannot reach api.telegram.org ({type(exc).__name__})") from None
        except ValueError:
            raise AlertError(f"Telegram gave an unexpected answer ({r.status_code})") from None
        if j.get("ok"):
            return j.get("result")
        wait = (j.get("parameters") or {}).get("retry_after")
        if wait and attempt < 2:
            time.sleep(min(int(wait), 60))
            continue
        if r.status_code in (401, 404):
            raise AlertError("Telegram does not know this bot token. Copy it again from @BotFather.")
        raise AlertError("Telegram: " + str(j.get("description") or r.status_code)[:200])


def send(token: str, chats: list[str], text: str) -> list[str]:
    """Send to every chat. Returns the errors."""
    errors = []
    for c in chats:
        try:
            _call(token, "sendMessage", {"chat_id": c, "text": text, "parse_mode": "HTML", "link_preview_options": {"is_disabled": True}})
        except AlertError as exc:
            errors.append(f"{c}: {exc}")
    return errors


def find_chats(token: str) -> list[dict]:
    """Chats that wrote to the bot lately, so nobody has to look up a chat ID."""
    out = {}
    for u in _call(token, "getUpdates", {"limit": 100}) or []:
        for k in ("message", "channel_post", "my_chat_member"):
            c = (u.get(k) or {}).get("chat")
            if c:
                name = c.get("title") or " ".join(x for x in (c.get("first_name"), c.get("last_name")) if x) or c.get("username") or "?"
                out[str(c["id"])] = {"id": str(c["id"]), "name": name[:80], "type": c.get("type")}
    return list(out.values())


# ───────────────────────── collecting ─────────────────────────

_queue: list[tuple[str, str, str, str]] = []       # (event, hostname, site, text)
_lock = threading.Lock()
_timer: threading.Timer | None = None


def notify(db, event: str, device, text: str = ""):
    """Queue one event. Never raises: an alert must not break a backup."""
    global _timer
    try:
        if not active(db) or (event != "ok" and event not in chosen(db)):
            return
        with _lock:
            _queue.append((event, device.hostname, device.site or "", " ".join(text.split())[:200]))
            if _timer is None:
                _timer = threading.Timer(COLLECT, flush)
                _timer.daemon = True
                _timer.start()
    except Exception:
        logger.exception("Alert could not be queued")


def compose(rows: list[tuple[str, str, str, str]]) -> str:
    e = html.escape
    parts = []
    for key, (head, _, _) in EVENTS.items():
        mine = list(dict.fromkeys(r for r in rows if r[0] == key))
        if not mine:
            continue
        lines = [f"<b>{head}</b>" + (f" ({len(mine)})" if len(mine) > 1 else "")]
        lines += [f"• <b>{e(h)}</b>" + (f" ({e(s)})" if s else "") + (f": {e(t)}" if t else "") for _, h, s, t in mine[:MAX_ROWS]]
        if len(mine) > MAX_ROWS:
            lines.append(f"… and {len(mine) - MAX_ROWS} more, see NCM")
        parts.append("\n".join(lines))
    text = ""
    for p in parts:                                    # whole sections only: cutting inside a tag would be refused
        while len(text) + len(p) > MAX_TEXT and "\n" in p:
            p = p.rsplit("\n", 1)[0]
        text += ("\n\n" if text else "") + p
    return text


def flush():
    global _timer
    with _lock:
        rows, _timer = list(_queue), None
        _queue.clear()
    if not rows:
        return
    from app.core.database import SessionLocal
    db = SessionLocal()
    try:
        if not active(db):
            return
        token, chats = store.get_secret(db, K_TOKEN), store.get_json(db, K_CHATS) or []
        db.commit()                                    # no open transaction while waiting for Telegram
        errors = send(token, chats, compose(rows)) if token else ["The saved token cannot be read"]
        store.set_json(db, K_LAST, {"at": utcnow().isoformat(), "events": len(rows), "error": "; ".join(errors)[:300] or None})
        if errors:
            logger.warning("Telegram alert: %s", "; ".join(errors))
    except Exception as exc:
        logger.warning("Telegram alert failed: %s", type(exc).__name__)
    finally:
        db.close()


# ───────────────────────── one alert per problem ─────────────────────────

def _down_key(kind: str, device_id: int) -> str:
    return f"alerts.down.{kind}.{device_id}"


def problem(db, kind: str, device, text: str, level: str = "1"):
    """Report a problem the first time only (again when its level changes)."""
    try:
        if not active(db):
            return
        k = _down_key(kind, device.id)
        if store.get(db, k) != level:
            store.set(db, k, level)
            notify(db, kind, device, text)
    except Exception:
        db.rollback()
        logger.exception("Alert state")


def recovered(db, kind: str, device, text: str):
    try:
        k = _down_key(kind, device.id)
        if store.get(db, k) is not None:
            store.set(db, k, None)
            notify(db, "ok", device, text)
    except Exception:
        db.rollback()
        logger.exception("Alert state")


def forget_device(db, device_id: int):
    for kind in EVENTS:
        store.set(db, _down_key(kind, device_id), None, commit=False)


def after_backup(db, device, result: dict):
    """Called once per device when a scheduled or bulk backup is finished with its retries."""
    if not result.get("success"):
        err = result.get("error") or "unknown error"
        if "SSH key of this device has changed" not in err:    # has its own alert
            problem(db, "backup", device, err.splitlines()[0][:160])


def after_success(db, device, *, changed: bool, first: bool, stats, state: dict):
    """Called for every successful backup."""
    recovered(db, "backup", device, "backup works again")
    if changed and not first:
        a, r = stats or (0, 0)
        by = f", last edit by {state['by']}" if state.get("by") else ""
        notify(db, "change", device, f"+{a} −{r} lines{by}")
    if state.get("unsaved") is True:
        n = state.get("lines")
        problem(db, "unsaved", device, f"{n} line{'' if n == 1 else 's'} would be lost at a restart" if n else "changes would be lost at a restart")
    elif state.get("unsaved") is False:
        recovered(db, "unsaved", device, "configuration is saved")


def after_health(db, device, row):
    import json
    if row.status in ("critical", "failed"):
        if "SSH key of this device has changed" in (row.error or ""):
            return
        try:
            issues = [i["text"] for i in json.loads(row.summary or "{}").get("issues", []) if i.get("severity") == "critical"]
        except (ValueError, KeyError, TypeError):
            issues = []
        text = ("health check failed: " + (row.error or "").splitlines()[0][:140]) if row.status == "failed" and row.error else "; ".join(issues[:3])
        problem(db, "health", device, text or row.status, row.status)
    else:
        recovered(db, "health", device, f"health is {row.status}")
