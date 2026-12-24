# Copyright (c) 2026 Justin Thomas. Licensed under the MIT License (see LICENSE).
# Network Config Manager™ and NCM™ are trademarks of Justin Thomas.

"""Manage read-only API keys (Admin and Super Admin)."""
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.deps import require_permission
from app.core.database import get_db
from app.core.timeutil import utcnow
from app.models.api_key import ApiKey
from app.services import apikeys
from app.services.audit import record_audit

router = APIRouter()


class KeyIn(BaseModel):
    name: str = Field(min_length=2, max_length=100)
    scopes: list[str] = Field(min_length=1)
    secrets: bool = False
    allowed_ips: str | None = Field(default=None, max_length=2000)
    expires_days: int | None = Field(default=365, ge=1, le=3650)     # None = never


def _ip(request: Request):
    return request.client.host if request.client else None


@router.get("")
def list_keys(db: Session = Depends(get_db), user=Depends(require_permission("api.manage"))):
    keys = db.query(ApiKey).order_by(ApiKey.revoked_at.isnot(None), ApiKey.id.desc()).all()
    return {"keys": [apikeys.view(k) for k in keys], "scopes": apikeys.SCOPES, "rate_per_min": apikeys.RATE_PER_MIN,
            "can_secrets": user.role == "super_admin"}


@router.post("")
def create_key(data: KeyIn, request: Request, db: Session = Depends(get_db), user=Depends(require_permission("api.manage"))):
    bad = [s for s in data.scopes if s not in apikeys.SCOPES]
    if bad:
        raise HTTPException(400, f"Unknown scope: {', '.join(bad)}")
    if data.secrets and user.role != "super_admin":
        raise HTTPException(403, "Only a Super Admin can make a key that reads passwords and keys in configurations")
    if data.secrets and "configs" not in data.scopes:
        raise HTTPException(400, "'Include secrets' needs the configs scope")
    try:
        row, key = apikeys.create(db, data.name, data.scopes, data.secrets, data.allowed_ips, data.expires_days, user)
    except ValueError as exc:
        raise HTTPException(400, f"Allowed IPs: {exc}")
    record_audit(db, user, "API_KEY_CREATE", "api_key", row.id, source_ip=_ip(request),
                 details=f"{row.name} ({row.prefix}…); scopes {', '.join(sorted(data.scopes))}"
                         f"{'; WITH SECRETS' if data.secrets else ''}; IPs {row.allowed_ips or 'any'}; "
                         f"expires {row.expires_at.date() if row.expires_at else 'never'}")
    return {**apikeys.view(row), "key": key}


@router.delete("/{key_id}")
def revoke_key(key_id: int, request: Request, db: Session = Depends(get_db), user=Depends(require_permission("api.manage"))):
    k = db.get(ApiKey, key_id)
    if not k:
        raise HTTPException(404, "API key not found")
    if k.secrets and user.role != "super_admin":
        raise HTTPException(403, "Only a Super Admin can revoke a key that reads secrets")
    if not k.revoked_at:
        k.revoked_at, k.revoked_by = utcnow(), user.username
        db.commit()
        record_audit(db, user, "API_KEY_REVOKE", "api_key", k.id, source_ip=_ip(request), details=f"{k.name} ({k.prefix}…)")
    return apikeys.view(k)
