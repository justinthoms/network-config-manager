# Copyright (c) 2026 Justin Thomas. Licensed under the MIT License (see LICENSE).
# Network Config Manager™ and NCM™ are trademarks of Justin Thomas.

"""SSH host keys: is this still the same device?

A device proves who it is with its host key. NCM remembers the key of the first successful
login (trust on first use) and checks it at every later login, before the password is sent.
A different key means the device was replaced or reset, its keys were made again, or another
machine answers on its address. NCM then stops and an Admin decides.

One address can have several trusted keys, for a pair of devices behind one management IP.
"""
from __future__ import annotations

import base64
import hashlib
import json
import logging

import paramiko

from app.core.timeutil import utcnow

logger = logging.getLogger("ncm.hostkeys")
MAX_KEYS = 6


class HostKeyChanged(RuntimeError):
    """The device showed a key NCM does not trust. The password was not sent."""


def fingerprint(blob: str) -> str:
    return "SHA256:" + base64.b64encode(hashlib.sha256(base64.b64decode(blob)).digest()).decode().rstrip("=")


def load(raw: str | None) -> list[dict]:
    try:
        v = json.loads(raw or "[]")
        return [k for k in v if isinstance(k, dict) and k.get("key")] if isinstance(v, list) else []
    except ValueError:
        return []


def pending(raw: str | None) -> dict | None:
    try:
        v = json.loads(raw or "null")
        return v if isinstance(v, dict) and v.get("key") else None
    except ValueError:
        return None


class _Policy(paramiko.MissingHostKeyPolicy):
    """Called by Paramiko after the key exchange and before the login."""

    def __init__(self, trusted: list[dict]):
        self.trusted = {k["key"] for k in trusted}
        self.seen: dict | None = None
        self.refused = False

    def missing_host_key(self, client, hostname, key):
        self.seen = {"type": key.get_name(), "key": key.get_base64()}
        if self.trusted and self.seen["key"] not in self.trusted:
            self.refused = True
            raise paramiko.SSHException("host key changed")


def _prefer(trusted: list[dict]):
    """Ask the device for the type of key NCM knows, so a new key type after an upgrade is not taken for a change."""
    known = {k.get("type") for k in trusted}

    def factory(sock, **kw):
        t = paramiko.Transport(sock, **kw)
        opts = t.get_security_options()
        mine = [k for k in opts.key_types if k in known or (k.startswith("rsa-sha2") and "ssh-rsa" in known)]
        if mine:
            opts.key_types = tuple(mine + [k for k in opts.key_types if k not in mine])
        return t
    return factory


def connect(handler, device, params: dict):
    """Open a Netmiko session to a device and check its host key. `handler` is Netmiko's ConnectHandler."""
    if params["device_type"].endswith("_telnet"):
        return handler(**params)                       # Telnet has no keys
    trusted = load(getattr(device, "host_keys", None))
    policy = _Policy(trusted)
    conn = handler(**params, auto_connect=False)
    build = conn._build_ssh_client

    def build_checked():
        client = build()
        client.set_missing_host_key_policy(policy)
        if trusted:
            real = client.connect
            client.connect = lambda *a, **k: real(*a, **{"transport_factory": _prefer(trusted), **k})
        return client
    conn._build_ssh_client = build_checked
    try:
        conn._open()
    except Exception:
        if policy.refused:
            _note_change(device.id, policy.seen)
            raise HostKeyChanged(
                f"The SSH key of this device has changed (now {policy.seen['type']} {fingerprint(policy.seen['key'])}), so NCM did "
                "not send the password. If the device was replaced, reset or upgraded, an Admin can accept the new key on the "
                "Devices page.") from None
        raise
    if policy.seen and (not trusted or getattr(device, "host_key_new", None)):
        _note_ok(device.id, policy.seen)
    return conn


def _session():
    from app.core.database import SessionLocal
    return SessionLocal()


def _note_ok(device_id, seen: dict):
    """First login: remember the key. Later: the trusted key is back, so an open warning is closed."""
    from app.models.device import Device
    db = _session()
    try:
        d = db.get(Device, device_id) if device_id else None
        if d is None:
            return
        keys = load(d.host_keys)
        if not keys:
            d.host_keys = json.dumps([{**seen, "added_at": utcnow().isoformat(), "by": None}])
        if any(k["key"] == seen["key"] for k in load(d.host_keys)):
            d.host_key_new = None
        db.commit()
    except Exception:
        db.rollback()
        logger.exception("Could not store the SSH key of device %s", device_id)
    finally:
        db.close()


def _note_change(device_id, seen: dict):
    from app.models.device import Device
    from app.services import alerts
    from app.services.audit import record_audit
    db = _session()
    try:
        d = db.get(Device, device_id) if device_id else None
        if d is None or (pending(d.host_key_new) or {}).get("key") == seen["key"]:
            return                                     # already reported
        d.host_key_new = json.dumps({**seen, "seen_at": utcnow().isoformat()})
        db.commit()
        record_audit(db, None, "HOST_KEY_CHANGED", "device", d.id, status="FAILED", details=f"{d.hostname}: {fingerprint(seen['key'])}")
        alerts.notify(db, "host_key", d, "SSH key changed. NCM does not log in until an Admin accepts the new key.")
    except Exception:
        db.rollback()
        logger.exception("Could not store the new SSH key of device %s", device_id)
    finally:
        db.close()


def view(device) -> dict:
    row = lambda k: {"type": k.get("type"), "fingerprint": fingerprint(k["key"]), "added_at": k.get("added_at"),  # noqa: E731
                     "seen_at": k.get("seen_at"), "by": k.get("by")}
    new = pending(device.host_key_new)
    return {"trusted": [row(k) for k in load(device.host_keys)], "new": row(new) if new else None}


def accept(device, fp: str, keep_old: bool, user: str):
    """Trust the new key. The caller commits. Raises ValueError when another key is waiting by now."""
    new = pending(device.host_key_new)
    if not new or fingerprint(new["key"]) != fp:
        raise ValueError("This key is no longer the one waiting. Reload the page and check again.")
    old = load(device.host_keys) if keep_old else []
    key = {"type": new["type"], "key": new["key"], "added_at": utcnow().isoformat(), "by": user}
    device.host_keys = json.dumps((old + [key])[-MAX_KEYS:])
    device.host_key_new = None


def forget(device):
    device.host_keys = device.host_key_new = None
