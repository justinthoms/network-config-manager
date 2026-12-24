# Copyright (c) 2026 Justin Thomas. Licensed under the MIT License (see LICENSE).
# Network Config Manager™ and NCM™ are trademarks of Justin Thomas.

"""Two-step sign-in with an authenticator app (TOTP, RFC 6238) and one-time recovery codes.

The secret is stored encrypted with DEVICE_ENCRYPTION_KEY, recovery codes only as hashes.
A code works once: the time step of the last accepted code is remembered.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
import struct
import time
from urllib.parse import quote

from sqlalchemy import or_

from app.core.crypto import decrypt_secret, encrypt_secret
from app.core.timeutil import utcnow
from app.models.user import User

STEP, DIGITS, WINDOW, RECOVERY = 30, 6, 1, 10
K_REQUIRED = "auth.require_2fa"                      # off | admins | all
POLICIES = ("off", "admins", "all")
_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"       # no 0/O, 1/I


def code_at(secret: str, step: int) -> str:
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    h = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    o = h[-1] & 15
    return str((struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % 10 ** DIGITS).zfill(DIGITS)


def _match(secret: str, code: str) -> int | None:
    """The time step the code belongs to (30 s of clock difference either way), or None."""
    now, found = int(time.time()) // STEP, None
    for s in range(now - WINDOW, now + WINDOW + 1):
        if hmac.compare_digest(code_at(secret, s), code):
            found = s
    return found


def enabled(user) -> bool:
    return bool(user.totp_enabled_at)


def begin(db, user) -> dict:
    """A new secret, not active until a code from the app confirms it."""
    secret = base64.b32encode(secrets.token_bytes(20)).decode()
    user.totp_secret = encrypt_secret(secret)
    db.commit()
    label = quote(f"NCM:{user.username}", safe=":")
    uri = f"otpauth://totp/{label}?secret={secret}&issuer=NCM&algorithm=SHA1&digits={DIGITS}&period={STEP}"
    import segno
    return {"secret": secret, "uri": uri, "qr": segno.make(uri, error="m").svg_data_uri(scale=5, border=3, light="#ffffff")}


def _use_step(db, user, step: int) -> bool:
    n = (db.query(User).filter(User.id == user.id, or_(User.totp_last_step.is_(None), User.totp_last_step < step))
         .update({"totp_last_step": step}, synchronize_session=False))
    db.commit()
    db.refresh(user)
    return n == 1


def _hash(code: str) -> str:
    return hashlib.sha256(re.sub(r"[^A-Z0-9]", "", code.upper()).encode()).hexdigest()


def new_recovery_codes(db, user) -> list[str]:
    raw = ["".join(secrets.choice(_ALPHABET) for _ in range(12)) for _ in range(RECOVERY)]
    user.totp_recovery = json.dumps([_hash(c) for c in raw])
    db.commit()
    return ["-".join(c[i:i + 4] for i in (0, 4, 8)) for c in raw]


def recovery_left(user) -> int:
    return len(json.loads(user.totp_recovery or "[]"))


def verify(db, user, code: str | None) -> str | None:
    """'app' or 'recovery' when the code is right and unused, else None."""
    code = (code or "").strip()
    digits = re.sub(r"\s", "", code)
    if re.fullmatch(r"[0-9]{6}", digits):
        if not user.totp_secret:
            return None
        step = _match(decrypt_secret(user.totp_secret), digits)
        return "app" if step is not None and _use_step(db, user, step) else None
    old = user.totp_recovery
    left, h = json.loads(old or "[]"), _hash(code)
    if h not in left:
        return None
    left.remove(h)
    n = (db.query(User).filter(User.id == user.id, User.totp_recovery == old)
         .update({"totp_recovery": json.dumps(left)}, synchronize_session=False))
    db.commit()
    db.refresh(user)
    return "recovery" if n == 1 else None


def activate(db, user, code: str) -> bool:
    if verify(db, user, code) != "app":
        return False
    user.totp_enabled_at = utcnow()
    db.commit()
    return True


def clear(user):
    user.totp_secret = user.totp_enabled_at = user.totp_last_step = user.totp_recovery = None


def policy(db) -> str:
    from app.services import settings_store as store
    p = store.get(db, K_REQUIRED, "off")
    return p if p in POLICIES else "off"


def required_for(db, user) -> bool:
    p = policy(db)
    return p == "all" or (p == "admins" and user.role in ("super_admin", "admin"))
