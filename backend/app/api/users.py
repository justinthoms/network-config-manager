# Copyright (c) 2026 Justin Thomas. Licensed under the MIT License (see LICENSE).
# Network Config Manager™ and NCM™ are trademarks of Justin Thomas.

import secrets

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.api.deps import require_permission
from app.core.database import get_db
from app.core.rbac import ROLE_PERMISSIONS
from app.models.user import User
from app.schemas.user import UserCreate, UserOut, UserUpdate
from app.services.audit import record_audit

router = APIRouter()
from app.core.security import hash_password, password_problem, login_limiter


def _check_password(password: str, username: str):
    problem = password_problem(password, username)
    if problem:
        raise HTTPException(400, problem)

@router.get("/", response_model=list[UserOut])
def list_users(db: Session = Depends(get_db), user: User = Depends(require_permission("users.view"))):
    return db.query(User).order_by(User.username).all()

@router.get("/roles")
def list_roles(user: User = Depends(require_permission("users.view"))):
    return {role: sorted(perms) for role, perms in ROLE_PERMISSIONS.items()}

@router.post("/", response_model=UserOut, status_code=201)
def create_user(payload: UserCreate, db: Session = Depends(get_db),
                current: User = Depends(require_permission("users.create"))):
    if payload.role not in ROLE_PERMISSIONS:
        raise HTTPException(400, "Invalid role")
    if db.query(User).filter(User.username == payload.username).first():
        raise HTTPException(409, "Username already exists")
    if payload.role == "super_admin" and current.role != "super_admin":
        raise HTTPException(403, "Only Super Admin can create Super Admin users")
    _check_password(payload.password, payload.username)
    user = User(
        username=payload.username, display_name=payload.display_name, email=payload.email,
        password_hash=hash_password(payload.password), role=payload.role,
        is_active=payload.is_active,
        must_change_password=True,          # the user sets their own password at first sign-in
        token_version=secrets.randbelow(2**30),   # old tokens of a deleted user with this name stay invalid
    )
    db.add(user); db.commit(); db.refresh(user)
    record_audit(db, current, "USER_CREATE", "user", user.id, details=f"username={user.username};role={user.role}")
    return user

@router.patch("/{user_id}", response_model=UserOut)
def update_user(user_id: int, payload: UserUpdate, db: Session = Depends(get_db),
                current: User = Depends(require_permission("users.edit"))):
    user = db.query(User).filter(User.id == user_id).first()
    if not user: raise HTTPException(404, "User not found")
    if user.role == "super_admin" and current.role != "super_admin":
        raise HTTPException(403, "Only Super Admin can change a Super Admin")
    if (user.role == "admin" and user.id != current.id and current.role != "super_admin"
            and (payload.password or (payload.is_active is not None and payload.is_active != user.is_active)
                 or (payload.role is not None and payload.role != user.role))):
        raise HTTPException(403, "Only Super Admin can reset, disable or change the role of another Admin")
    if payload.role is not None:
        if payload.role not in ROLE_PERMISSIONS: raise HTTPException(400, "Invalid role")
        if payload.role == "super_admin" and current.role != "super_admin":
            raise HTTPException(403, "Only Super Admin can assign Super Admin")
        if user.id == current.id and payload.role != current.role:
            raise HTTPException(400, "You cannot change your own role")
        if user.role != payload.role:
            user.token_version = (user.token_version or 0) + 1   # new permissions apply at next sign-in
        user.role = payload.role
    if payload.display_name is not None: user.display_name = payload.display_name
    if payload.email is not None: user.email = payload.email
    if payload.password:
        _check_password(payload.password, user.username)
        user.password_hash = hash_password(payload.password)
        user.token_version = (user.token_version or 0) + 1
        user.must_change_password = user.id != current.id   # a reset password is temporary
        login_limiter.success(user.username)                # also unlocks the account
    if payload.is_active is not None:
        if user.id == current.id and not payload.is_active:
            raise HTTPException(400, "You cannot disable your own account")
        if user.is_active and not payload.is_active:
            user.token_version = (user.token_version or 0) + 1
        user.is_active = payload.is_active
    db.commit(); db.refresh(user)
    record_audit(db, current, "USER_UPDATE", "user", user.id, details=f"username={user.username};role={user.role}")
    return user

@router.delete("/{user_id}", status_code=204)
def delete_user(user_id: int, db: Session = Depends(get_db),
                current: User = Depends(require_permission("users.delete"))):
    if user_id == current.id: raise HTTPException(400, "You cannot delete your own account")
    user = db.query(User).filter(User.id == user_id).first()
    if not user: raise HTTPException(404, "User not found")
    if user.role == "super_admin" and current.role != "super_admin":
        raise HTTPException(403, "Only Super Admin can delete Super Admin")
    name = user.username
    # personal AI providers (with their API keys) and settings go too: ids can be used again
    from app.models.ai_provider import AIProvider
    from app.services import settings_store as store
    db.query(AIProvider).filter(AIProvider.owner_id == user_id).delete(synchronize_session=False)
    for key in ("ai", "look"):
        store.set(db, f"user.{user_id}.{key}", None, commit=False)
    db.delete(user); db.commit()
    record_audit(db, current, "USER_DELETE", "user", user_id, details=f"username={name}")


@router.post("/{user_id}/2fa/reset", response_model=UserOut)
def reset_two_step(user_id: int, db: Session = Depends(get_db), current: User = Depends(require_permission("users.edit"))):
    """For a user who lost the phone: they sign in with the password and set it up again."""
    user = db.get(User, user_id)
    if not user:
        raise HTTPException(404, "User not found")
    if user.id == current.id:
        raise HTTPException(400, "Turn your own two-step sign-in off in My profile")
    if user.role in ("super_admin", "admin") and current.role != "super_admin":
        raise HTTPException(403, "Only Super Admin can reset two-step sign-in of an Admin")
    from app.services import twofactor
    twofactor.clear(user)
    user.token_version = (user.token_version or 0) + 1
    db.commit()
    db.refresh(user)
    record_audit(db, current, "2FA_RESET", "user", user.id, details=f"username={user.username}")
    return user
