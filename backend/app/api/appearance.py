# Copyright (c) 2026 Justin Thomas. Licensed under the MIT License (see LICENSE).
# Network Config Manager™ and NCM™ are trademarks of Justin Thomas.

"""Per-user appearance (layout and colours), kept on the server so it follows the
user to every browser, with a default for users who have not chosen one."""
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.deps import current_user
from app.core.database import get_db
from app.services import settings_store as store
from app.services.audit import record_audit

router = APIRouter()

LOOKS = {
    "classic-light": "Classic Light",
    "classic-dark": "Classic Dark",
    "noc": "NOC Night",
    "paper": "Paper Ops",
    "topology": "Topology",
    "bento": "Bento",
}
K_DEFAULT = "ui.default_look"
PATTERN = "^(" + "|".join(LOOKS) + ")$"


def _key(user_id: int) -> str:
    return f"user.{user_id}.look"


def default_look(db) -> str:
    v = store.get(db, K_DEFAULT, "classic-light")
    return v if v in LOOKS else "classic-light"


class LookIn(BaseModel):
    look: str | None = Field(default=None, pattern=PATTERN)     # None: follow the default


class DefaultIn(BaseModel):
    look: str = Field(pattern=PATTERN)


def _view(db, user):
    own = store.get(db, _key(user.id))
    own = own if own in LOOKS else None
    return {"look": own or default_look(db), "chosen": own, "default": default_look(db),
            "looks": [{"id": k, "name": v} for k, v in LOOKS.items()],
            "can_set_default": user.role == "super_admin"}


@router.get("")
def get_appearance(db: Session = Depends(get_db), user=Depends(current_user)):
    return _view(db, user)


@router.put("")
def put_appearance(data: LookIn, db: Session = Depends(get_db), user=Depends(current_user)):
    store.set(db, _key(user.id), data.look)
    return _view(db, user)


@router.put("/default")
def put_default(data: DefaultIn, db: Session = Depends(get_db), user=Depends(current_user)):
    if user.role != "super_admin":
        raise HTTPException(403, "Only a Super Admin can set the default appearance")
    store.set(db, K_DEFAULT, data.look)
    record_audit(db, user, "UI_DEFAULT_LOOK", "system", "appearance", details=data.look)
    return _view(db, user)
