# Copyright (c) 2026 Justin Thomas. Licensed under the MIT License (see LICENSE).
# Network Config Manager™ and NCM™ are trademarks of Justin Thomas.

"""Read-only API keys for other applications (NOC dashboards, Zabbix, scripts).

- A key is created by an Admin or Super Admin, shown once, and stored only as a SHA-256 hash.
- Every key is read-only: /api/v1 has GET routes only, and a key is not accepted anywhere else.
- Scopes limit what a key may read; an IP allow-list and an expiry date are optional.
- Configurations are returned with passwords and keys hidden, unless a Super Admin made the
  key with "include secrets".
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import secrets as _secrets
import threading
import time
from collections import deque
from datetime import timedelta
from types import SimpleNamespace

from app.core.timeutil import utcnow

PREFIX = "ncm_"
SCOPES = {
    "devices": "Devices: list, search by name, IP or site, details",
    "configs": "Configurations: latest and older backups, config search, changes and diffs",
    "health": "Health: status, CPU, memory and issues per device",
    "inventory": "Inventory: model, software, serial; find a MAC or IP",
}
RATE_PER_MIN = 120
_hits: dict[int, deque] = {}
_used: dict[int, float] = {}
_pending: dict[int, int] = {}
_lock = threading.Lock()


def hash_key(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


def new_key() -> str:
    return PREFIX + _secrets.token_urlsafe(32)


def parse_ips(text: str | None) -> list:
    nets = []
    for part in (text or "").replace("\n", ",").split(","):
        part = part.strip()
        if part:
            nets.append(ipaddress.ip_network(part, strict=False))      # ValueError on a bad entry
    return nets


def ip_allowed(key, ip: str | None) -> bool:
    nets = parse_ips(key.allowed_ips)
    if not nets:
        return True
    try:
        a = ipaddress.ip_address(ip or "")
    except ValueError:
        return False
    a = getattr(a, "ipv4_mapped", None) or a
    return any(a.version == n.version and a in n for n in nets)


def create(db, name, scopes, secrets, allowed_ips, expires_days, user):
    from app.models.api_key import ApiKey
    key = new_key()
    row = ApiKey(name=name.strip(), prefix=key[:12], key_hash=hash_key(key), scopes=json.dumps(sorted(set(scopes))),
                 secrets=bool(secrets), allowed_ips=",".join(str(n) for n in parse_ips(allowed_ips)) or None,
                 created_by=user.username,
                 expires_at=utcnow() + timedelta(days=expires_days) if expires_days else None)
    db.add(row)
    db.commit()
    db.refresh(row)
    return row, key


def view(k) -> dict:
    now = utcnow()
    state = "revoked" if k.revoked_at else "expired" if k.expires_at and k.expires_at < now else "active"
    return {"id": k.id, "name": k.name, "prefix": k.prefix, "scopes": json.loads(k.scopes or "[]"), "secrets": k.secrets,
            "allowed_ips": [x for x in (k.allowed_ips or "").split(",") if x], "created_by": k.created_by,
            "created_at": k.created_at.isoformat() if k.created_at else None,
            "expires_at": k.expires_at.isoformat() if k.expires_at else None,
            "revoked_at": k.revoked_at.isoformat() if k.revoked_at else None, "revoked_by": k.revoked_by,
            "last_used_at": k.last_used_at.isoformat() if k.last_used_at else None, "last_used_ip": k.last_used_ip,
            "use_count": (k.use_count or 0) + _pending.get(k.id, 0), "state": state}


class ApiError(Exception):
    def __init__(self, status, msg):
        self.status, self.msg = status, msg


def authenticate(db, raw: str | None, ip: str | None):
    """The ApiKey for a request, or ApiError. Counts the call and applies the rate limit."""
    from app.models.api_key import ApiKey
    if not raw or not raw.startswith(PREFIX):
        raise ApiError(401, "Send an NCM API key: 'Authorization: Bearer ncm_…' or 'X-API-Key: ncm_…'")
    k = db.query(ApiKey).filter(ApiKey.key_hash == hash_key(raw)).first()
    if not k:
        raise ApiError(401, "Unknown API key")
    if k.revoked_at:
        raise ApiError(401, "This API key was revoked")
    if k.expires_at and k.expires_at < utcnow():
        raise ApiError(401, "This API key has expired")
    if not ip_allowed(k, ip):
        raise ApiError(403, f"This API key may not be used from {ip}")
    now = time.monotonic()
    with _lock:
        q = _hits.setdefault(k.id, deque())
        while q and now - q[0] > 60:
            q.popleft()
        if len(q) >= RATE_PER_MIN:
            raise ApiError(429, f"Too many requests: at most {RATE_PER_MIN} a minute per key")
        q.append(now)
        _pending[k.id] = _pending.get(k.id, 0) + 1
        write = now - _used.get(k.id, -1e9) > 30           # write usage at most every 30 s per key
        if write:
            _used[k.id] = now
            n, _pending[k.id] = _pending[k.id], 0
    if write:
        k.use_count = ApiKey.use_count + n              # added in the database: other workers count too
        k.last_used_at, k.last_used_ip = utcnow(), ip
        db.commit()
    return k


def principal(k):
    """A stand-in user for reusing NCM's read functions: masked unless the key may see secrets."""
    return SimpleNamespace(id=None, username=f"api:{k.name}", role="admin" if k.secrets else "viewer", api_key_id=k.id)
