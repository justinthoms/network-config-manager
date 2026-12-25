# Copyright (c) 2026 Justin Thomas. Licensed under the MIT License (see LICENSE).
# Network Config Manager™ and NCM™ are trademarks of Justin Thomas.

import math

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.deps import current_user
from app.core.config import settings
from app.core.database import get_db
from app.core.rbac import ROLE_PERMISSIONS
from app.core.security import (verify_password, create_access_token, hash_password, password_problem,
                               needs_rehash, login_limiter)
from app.models.user import User
from app.schemas.auth import LoginRequest, TokenResponse
from app.services import twofactor
from app.services.audit import record_audit
from app.core.timeutil import utcnow

router = APIRouter()


def _ip(request: Request) -> str | None:
    return request.client.host if request.client else None


@router.post("/login", response_model=TokenResponse)
def login(data: LoginRequest, request: Request, db: Session = Depends(get_db)):
    source = _ip(request)
    name = (data.username or "").strip()
    user = db.query(User).filter(User.username == name).first()
    wait = login_limiter.attempt(name, source, known=bool(user and source and user.last_login_ip == source))
    if wait:
        if login_limiter.tell(source):
            record_audit(db, None, "LOGIN", "auth", name[:100], "BLOCKED", "Too many failed sign-ins (noted once a minute)", source)
        raise HTTPException(429, f"Too many failed sign-ins. Try again in {math.ceil(wait / 60)} minute(s).")
    ok = verify_password(data.password, user.password_hash if user else None)
    if not user or not user.is_active or not ok:
        locked = login_limiter.just_locked(name)
        record_audit(db, user, "LOGIN", "auth", name[:100], "FAILED",
                     "Invalid credentials or inactive user"
                     + (f"; locked for {settings.login_lockout_minutes} min" if locked else ""), source)
        raise HTTPException(401, "Invalid username or password")
    second = None
    if twofactor.enabled(user):
        if not (data.code or "").strip():
            # not a sign-in yet: earlier failures keep counting, so codes cannot be tried without limit
            login_limiter.undo(name, source)
            raise HTTPException(401, "code_required")
        second = twofactor.verify(db, user, data.code)
        if not second:
            locked = login_limiter.just_locked(name)
            record_audit(db, user, "LOGIN", "auth", name[:100], "FAILED", "wrong two-step code"
                         + (f"; locked for {settings.login_lockout_minutes} min" if locked else ""), source)
            raise HTTPException(401, "Wrong or already used code")
    login_limiter.success(name, source)
    if password_problem(data.password, user.username):
        user.must_change_password = True
    if needs_rehash(user.password_hash):
        user.password_hash = hash_password(data.password)
    user.last_login_at, user.last_login_ip = utcnow(), source
    db.commit()
    record_audit(db, user, "LOGIN", "auth", user.username, "SUCCESS",
                 "; ".join(x for x in ("password change required" if user.must_change_password else "",
                                       f"recovery code used, {twofactor.recovery_left(user)} left" if second == "recovery" else
                                       "two-step" if second else "") if x) or None, source)
    return TokenResponse(access_token=create_access_token(user.username, user.token_version))


@router.get("/me")
def me(user: User = Depends(current_user), db: Session = Depends(get_db)):
    return _me(user, db)


def _me(user: User, db: Session) -> dict:
    return {
        "two_step": twofactor.enabled(user),
        "two_step_required": not twofactor.enabled(user) and twofactor.required_for(db, user),
        "id": user.id, "username": user.username, "display_name": user.display_name,
        "email": user.email, "role": user.role, "is_active": user.is_active,
        "permissions": sorted(ROLE_PERMISSIONS.get(user.role, set())),
        "must_change_password": bool(user.must_change_password),
        "session_idle_minutes": max(0, settings.session_idle_minutes),
        "last_login_at": user.last_login_at.isoformat() if user.last_login_at else None,
        "password_changed_at": user.password_changed_at.isoformat() if user.password_changed_at else None,
    }


class ProfileIn(BaseModel):
    display_name: str | None = Field(default=None, max_length=150)
    email: str | None = Field(default=None, max_length=255)
    current_password: str | None = Field(default=None, max_length=200)
    new_password: str | None = Field(default=None, max_length=200)


@router.patch("/me")
def update_me(data: ProfileIn, request: Request, db: Session = Depends(get_db),
              user: User = Depends(current_user)):
    u = db.get(User, user.id)
    if data.display_name is not None:
        u.display_name = data.display_name.strip() or None
    if data.email is not None:
        u.email = data.email.strip() or None
    new_token = None
    if data.new_password:
        # counted like a sign-in: a stolen session must not be able to guess the password
        _confirm(db, request, u, "PASSWORD_CHANGE", password=data.current_password or "", wrong="Current password is wrong")
        problem = password_problem(data.new_password, u.username)
        if problem:
            raise HTTPException(400, problem)
        if verify_password(data.new_password, u.password_hash):
            raise HTTPException(400, "The new password must be different from the current one")
        u.password_hash = hash_password(data.new_password)
        u.must_change_password = False
        u.password_changed_at = utcnow()
        u.token_version = (u.token_version or 0) + 1      # sign out every other session
        new_token = create_access_token(u.username, u.token_version)
    db.commit()
    record_audit(db, u, "PROFILE_UPDATE", "user", u.id, details="password changed" if data.new_password else None,
                 source_ip=_ip(request))
    out = _me(u, db)
    if new_token:
        out["access_token"] = new_token
    return out


@router.post("/logout-all")
def logout_all(request: Request, db: Session = Depends(get_db), user: User = Depends(current_user)):
    u = db.get(User, user.id)
    u.token_version = (u.token_version or 0) + 1
    db.commit()
    record_audit(db, u, "LOGOUT_ALL", "user", u.id, source_ip=_ip(request))
    return {"success": True}


# ───────────────────────── two-step sign-in ─────────────────────────

class PasswordIn(BaseModel):
    password: str = Field(max_length=200)


class CodeIn(BaseModel):
    code: str = Field(min_length=6, max_length=40)


class BothIn(PasswordIn, CodeIn):
    pass


def _confirm(db, request, u, action, password=None, code=None, wrong="Your password is not correct"):
    """Password and/or code again, counted by the same lockout as sign-ins."""
    ip = _ip(request)
    wait = login_limiter.attempt(u.username, ip, known=bool(ip and u.last_login_ip == ip))
    if wait:
        raise HTTPException(429, f"Too many failed attempts. Try again in {math.ceil(wait / 60)} minute(s).")
    problem = None
    if password is not None and not verify_password(password, u.password_hash):
        problem = wrong
    elif code is not None and not twofactor.verify(db, u, code):
        problem = "Wrong or already used code"
    if problem:
        record_audit(db, u, action, "user", u.id, "FAILED", problem, ip)
        raise HTTPException(400, problem)
    login_limiter.undo(u.username, ip)


@router.get("/2fa")
def two_step_status(db: Session = Depends(get_db), user: User = Depends(current_user)):
    return {"enabled": twofactor.enabled(user), "required": twofactor.required_for(db, user), "policy": twofactor.policy(db),
            "since": user.totp_enabled_at.isoformat() if user.totp_enabled_at else None,
            "recovery_left": twofactor.recovery_left(user) if twofactor.enabled(user) else None}


@router.post("/2fa/setup")
def two_step_setup(data: PasswordIn, request: Request, db: Session = Depends(get_db), user: User = Depends(current_user)):
    """A new secret as QR code; nothing changes at sign-in until /2fa/enable confirms a code."""
    u = db.get(User, user.id)
    if twofactor.enabled(u):
        raise HTTPException(400, "Two-step sign-in is already on. Turn it off first to move it to another phone.")
    _confirm(db, request, u, "2FA_SETUP", password=data.password)
    return twofactor.begin(db, u)


@router.post("/2fa/enable")
def two_step_enable(data: CodeIn, request: Request, db: Session = Depends(get_db), user: User = Depends(current_user)):
    u = db.get(User, user.id)
    if twofactor.enabled(u) or not u.totp_secret:
        raise HTTPException(400, "Start the setup first")
    if not twofactor.activate(db, u, data.code):
        raise HTTPException(400, "This code is not right. Check that the phone's clock is set automatically and try the next code.")
    codes = twofactor.new_recovery_codes(db, u)
    u.token_version = (u.token_version or 0) + 1            # other sessions sign in again, with the code
    db.commit()
    record_audit(db, u, "2FA_ENABLE", "user", u.id, source_ip=_ip(request))
    return {"recovery_codes": codes, "access_token": create_access_token(u.username, u.token_version)}


@router.post("/2fa/recovery-codes")
def two_step_recovery(data: BothIn, request: Request, db: Session = Depends(get_db), user: User = Depends(current_user)):
    u = db.get(User, user.id)
    if not twofactor.enabled(u):
        raise HTTPException(400, "Two-step sign-in is off")
    _confirm(db, request, u, "2FA_RECOVERY_CODES", data.password, data.code)
    codes = twofactor.new_recovery_codes(db, u)
    record_audit(db, u, "2FA_RECOVERY_CODES", "user", u.id, source_ip=_ip(request))
    return {"recovery_codes": codes}


@router.post("/2fa/disable")
def two_step_disable(data: BothIn, request: Request, db: Session = Depends(get_db), user: User = Depends(current_user)):
    u = db.get(User, user.id)
    if not twofactor.enabled(u):
        raise HTTPException(400, "Two-step sign-in is off")
    _confirm(db, request, u, "2FA_DISABLE", data.password, data.code)
    twofactor.clear(u)
    db.commit()
    record_audit(db, u, "2FA_DISABLE", "user", u.id, source_ip=_ip(request))
    return {"enabled": False, "required": twofactor.required_for(db, u)}
