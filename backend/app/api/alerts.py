# Copyright (c) 2026 Justin Thomas. Licensed under the MIT License (see LICENSE).
# Network Config Manager™ and NCM™ are trademarks of Justin Thomas.

"""Telegram alert settings."""
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.deps import require_permission
from app.core.database import get_db
from app.services import alerts
from app.services import settings_store as store
from app.services.audit import record_audit

router = APIRouter()
manage = require_permission("alerts.manage")


class AlertSettings(BaseModel):
    enabled: bool | None = None
    token: str | None = Field(default=None, max_length=100)            # "" removes it
    chats: list[str] | None = Field(default=None, max_length=10)
    events: list[str] | None = Field(default=None, max_length=20)


class TokenIn(BaseModel):
    token: str | None = Field(default=None, max_length=100)            # empty = the saved one


def _token(db, given: str | None) -> str:
    t = (given or "").strip() or store.get_secret(db, alerts.K_TOKEN)
    if not t:
        raise HTTPException(400, "Enter the bot token first")
    if not alerts.TOKEN_RE.fullmatch(t):
        raise HTTPException(400, "This does not look like a bot token. It looks like 123456789:AA… and comes from @BotFather.")
    return t


@router.get("")
def get_alerts(db: Session = Depends(get_db), user=Depends(manage)):
    return alerts.view(db)


@router.put("")
def put_alerts(data: AlertSettings, db: Session = Depends(get_db), user=Depends(manage)):
    what = []
    if data.token is not None:
        store.set_secret(db, alerts.K_TOKEN, _token(db, data.token) if data.token.strip() else None)
        what.append("bot token " + ("saved" if data.token.strip() else "removed"))
    if data.chats is not None:
        chats = list(dict.fromkeys(c.strip() for c in data.chats if c.strip()))
        bad = [c for c in chats if not alerts.CHAT_RE.fullmatch(c)]
        if bad:
            raise HTTPException(400, f"Not a chat ID: {bad[0][:60]}. It is a number such as 123456789 or -1001234567890, or @channelname.")
        store.set_json(db, alerts.K_CHATS, chats)
        what.append(f"chats: {', '.join(chats) or 'none'}")
    if data.events is not None:
        ev = [e for e in data.events if e in alerts.EVENTS and e != "ok"]
        store.set_json(db, alerts.K_EVENTS, ev)
        what.append(f"events: {', '.join(ev) or 'none'}")
    if data.enabled is not None:
        if data.enabled and not (store.get(db, alerts.K_TOKEN) and store.get_json(db, alerts.K_CHATS)):
            raise HTTPException(400, "Save a bot token and a chat first")
        store.set(db, alerts.K_ON, "1" if data.enabled else "0")
        what.append("on" if data.enabled else "off")
    record_audit(db, user, "ALERT_SETTINGS", "system", "alerts", details="; ".join(what))
    return alerts.view(db)


@router.post("/chats")
def chats(data: TokenIn, db: Session = Depends(get_db), user=Depends(manage)):
    try:
        return {"chats": alerts.find_chats(_token(db, data.token))}
    except alerts.AlertError as exc:
        raise HTTPException(502, str(exc))


@router.post("/test")
def test(db: Session = Depends(get_db), user=Depends(manage)):
    ids = store.get_json(db, alerts.K_CHATS) or []
    if not ids:
        raise HTTPException(400, "Save a chat first")
    errors = alerts.send(_token(db, None), ids, "✅ <b>NCM test message</b>\nAlerts from Network Config Manager arrive here.")
    if errors:
        raise HTTPException(502, "; ".join(errors))
    return {"sent": len(ids)}
