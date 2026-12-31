# Copyright (c) 2026 Justin Thomas. Licensed under the MIT License (see LICENSE).
# Network Config Manager™ and NCM™ are trademarks of Justin Thomas.

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from app.core.database import get_db
from app.api.deps import require_permission
from app.core.rbac import has_permission
from app.core.crypto import encrypt_secret
from app.models.device import Device
from app.models.backup import Backup
from app.models.schedule import BackupSchedule
from app.services.scheduler import remove_device_schedule
from app.schemas.device import DeviceCreate, DeviceUpdate, DeviceOut
from app.services import hostkeys
from app.services.network import test_connection
from app.services.audit import record_audit

router = APIRouter()

@router.get("/", response_model=list[DeviceOut])
def list_devices(db: Session = Depends(get_db), user=Depends(require_permission("devices.view"))):
    return db.query(Device).order_by(Device.hostname).all()

from app.services.network import SUPPORTED


def _check_vendor(vendor: str):
    if (vendor or "").lower() not in SUPPORTED:
        raise HTTPException(400, f"Unsupported vendor. Choose one of: {', '.join(sorted(SUPPORTED))}")


def _check_protocol(protocol: str, vendor: str | None = None):
    if (protocol or "ssh").lower() not in ("ssh", "telnet"):
        raise HTTPException(400, "Protocol must be ssh or telnet")
    from app.services import vendors
    spec = vendors.get(vendor)
    if (protocol or "ssh").lower() == "telnet" and spec is not None and not spec.telnet:
        raise HTTPException(400, f"{spec.label} does not support Telnet in NCM. Use SSH.")


@router.post("/", response_model=DeviceOut)
def create_device(data: DeviceCreate, db: Session = Depends(get_db),
                  user=Depends(require_permission("devices.create"))):
    _check_vendor(data.vendor)
    if db.query(Device).filter(Device.hostname == data.hostname).first():
        raise HTTPException(409, "Hostname already exists")
    _check_protocol(data.protocol, data.vendor)
    device = Device(hostname=data.hostname, management_ip=data.management_ip, vendor=data.vendor.lower(),
        model=data.model, username=data.username, password_encrypted=encrypt_secret(data.password),
        ssh_port=data.ssh_port, protocol=(data.protocol or "ssh").lower(), site=data.site)
    db.add(device); db.commit(); db.refresh(device)
    try:
        from app.services.backup_policy import on_device_created
        scheduled = on_device_created(db, device)
    except Exception:
        scheduled = False
    record_audit(db, user, "DEVICE_CREATE", "device", device.id,
                 details=f"hostname={device.hostname}" + (";auto_schedule=on" if scheduled else ""))
    return device

@router.patch("/{device_id}", response_model=DeviceOut)
def update_device(device_id: int, data: DeviceUpdate, db: Session = Depends(get_db),
                  user=Depends(require_permission("devices.edit"))):
    device = db.query(Device).filter(Device.id == device_id).first()
    if not device: raise HTTPException(404, "Device not found")
    moved = ((data.management_ip is not None and data.management_ip != device.management_ip)
             or (data.ssh_port is not None and data.ssh_port != device.ssh_port)
             or (data.protocol is not None and data.protocol.lower() != (device.protocol or "ssh").lower()))
    if moved and not data.password and not has_permission(user.role, "devices.credentials"):
        # NCM would send the saved password to the new address; whoever changes it must know the password
        raise HTTPException(400, "Enter the device password again to change its address, port or protocol")
    before = f"{device.management_ip}:{device.ssh_port}/{device.protocol}"
    if data.hostname is not None and data.hostname != device.hostname:
        if db.query(Device).filter(Device.hostname == data.hostname, Device.id != device_id).first():
            raise HTTPException(409, "Hostname already exists")
        device.hostname = data.hostname
    if data.management_ip is not None: device.management_ip = data.management_ip
    if data.vendor is not None:
        _check_vendor(data.vendor); device.vendor = data.vendor.lower()
    if data.protocol is not None:
        device.protocol = data.protocol.lower()
    if data.protocol is not None or data.vendor is not None:
        _check_protocol(device.protocol, device.vendor)
    if data.model is not None: device.model = data.model
    if data.username is not None: device.username = data.username
    if data.password: device.password_encrypted = encrypt_secret(data.password)
    if data.ssh_port is not None: device.ssh_port = data.ssh_port
    if data.site is not None: device.site = data.site
    if data.enabled is not None: device.enabled = data.enabled
    if moved:                                 # another address: its key is learned at the next login
        hostkeys.forget(device)
    db.commit(); db.refresh(device)
    after = f"{device.management_ip}:{device.ssh_port}/{device.protocol}"
    record_audit(db, user, "DEVICE_UPDATE", "device", device.id,
                 details=f"hostname={device.hostname}" + (f";address {before} -> {after}" if after != before else "")
                 + (";password changed" if data.password else ""))
    return device

@router.delete("/{device_id}")
def delete_device(device_id: int, db: Session = Depends(get_db),
                  user=Depends(require_permission("devices.delete"))):
    device = db.query(Device).filter(Device.id == device_id).first()
    if not device: raise HTTPException(404, "Device not found")
    name = device.hostname
    remove_device_schedule(device_id)
    db.query(BackupSchedule).filter(BackupSchedule.device_id == device_id).delete(synchronize_session=False)
    db.query(Backup).filter(Backup.device_id == device_id).delete(synchronize_session=False)
    from app.models.health import HealthCheck
    from app.models.ai_review import AIReview
    db.query(HealthCheck).filter(HealthCheck.device_id == device_id).delete(synchronize_session=False)
    db.query(AIReview).filter(AIReview.device_id == device_id).delete(synchronize_session=False)
    from app.models.net_entry import NetEntry
    from app.models.port_job import PortJob
    db.query(NetEntry).filter(NetEntry.device_id == device_id).delete(synchronize_session=False)
    # SQLite can give the same id to the next device: its port changes must not be offered for rollback there
    db.query(PortJob).filter(PortJob.device_id == device_id).delete(synchronize_session=False)
    from app.services import alerts
    alerts.forget_device(db, device_id)
    db.delete(device); db.commit()
    record_audit(db, user, "DEVICE_DELETE", "device", device_id, details=f"hostname={name};backup_files=retained")
    return {"success": True, "message": "Device deleted; backup files were retained"}

@router.post("/{device_id}/test")
def connection_test(device_id: int, db: Session = Depends(get_db),
                    user=Depends(require_permission("devices.test"))):
    device = db.query(Device).filter(Device.id == device_id).first()
    if not device: raise HTTPException(404, "Device not found")
    result = test_connection(device)
    record_audit(db, user, "DEVICE_TEST", "device", device_id,
                 status="SUCCESS" if result.get("success") else "FAILED",
                 details=result.get("message"))
    return result


# ───────────── SSH host key ─────────────

from typing import Literal  # noqa: E402

from pydantic import BaseModel as _KeyBM  # noqa: E402


class HostKeyAction(_KeyBM):
    action: Literal["replace", "add", "forget"]      # trust only the new key / the new key as well / learn again
    fingerprint: str | None = None                    # the key the admin looked at


@router.get("/{device_id}/host-key")
def host_key(device_id: int, db: Session = Depends(get_db), user=Depends(require_permission("devices.view"))):
    device = db.get(Device, device_id)
    if not device: raise HTTPException(404, "Device not found")
    return {"hostname": device.hostname, "vendor": device.vendor, "protocol": device.protocol, **hostkeys.view(device)}


@router.post("/{device_id}/host-key")
def host_key_action(device_id: int, data: HostKeyAction, db: Session = Depends(get_db),
                    user=Depends(require_permission("devices.credentials"))):
    device = db.get(Device, device_id)
    if not device: raise HTTPException(404, "Device not found")
    if data.action == "forget":
        hostkeys.forget(device)
    else:
        try:
            hostkeys.accept(device, data.fingerprint or "", data.action == "add", user.username)
        except ValueError as exc:
            raise HTTPException(409, str(exc))
    db.commit()
    record_audit(db, user, "HOST_KEY_" + {"replace": "ACCEPT", "add": "ADD", "forget": "FORGET"}[data.action], "device", device.id,
                 details=f"{device.hostname}: {data.fingerprint or 'all keys'}")
    return {"hostname": device.hostname, "vendor": device.vendor, "protocol": device.protocol, **hostkeys.view(device)}


# ───────────── bulk login change (password rotation) ─────────────

from pydantic import BaseModel as _BM, Field as _F, model_validator as _mv  # noqa: E402


class CredFilter(_BM):
    all: bool = False                                                  # every device
    device_ids: list[int] | None = _F(default=None, max_length=10000)
    current_username: str | None = _F(default=None, max_length=100)    # devices that log in as this user
    site: str | None = _F(default=None, max_length=100)
    vendor: str | None = _F(default=None, max_length=50)

    @_mv(mode="after")
    def _some_filter(self):
        if not (self.all or self.device_ids or self.current_username or self.site or self.vendor):
            raise ValueError("Choose which devices: a current username, site, vendor, devices, or all")
        return self


class CredChange(CredFilter):
    new_username: str | None = _F(default=None, max_length=100)
    new_password: str | None = _F(default=None, max_length=200)
    verify: bool = True                                                # test the new login first, save only where it works

    @_mv(mode="after")
    def _something_to_change(self):
        self.new_username = (self.new_username or "").strip() or None
        if not self.new_username and not self.new_password:
            raise ValueError("Enter a new username, a new password, or both")
        return self


def _matched(db: Session, f: CredFilter) -> list[Device]:
    q = db.query(Device)
    if f.device_ids:
        q = q.filter(Device.id.in_(f.device_ids))
    if f.current_username:
        q = q.filter(Device.username == f.current_username.strip())
    if f.site:
        q = q.filter(Device.site == f.site)
    if f.vendor:
        q = q.filter(Device.vendor == f.vendor.lower())
    return q.order_by(Device.site, Device.hostname).all()


@router.get("/credentials/usernames")
def credential_usernames(db: Session = Depends(get_db), user=Depends(require_permission("devices.credentials"))):
    """The usernames devices log in with now, and how many devices use each."""
    from sqlalchemy import func
    rows = db.query(Device.username, func.count(Device.id)).group_by(Device.username).order_by(func.count(Device.id).desc()).all()
    return [{"username": u, "devices": n} for u, n in rows]


@router.post("/credentials/preview")
def credential_preview(data: CredFilter, db: Session = Depends(get_db), user=Depends(require_permission("devices.credentials"))):
    devs = _matched(db, data)
    return {"count": len(devs), "devices": [{"id": d.id, "hostname": d.hostname, "site": d.site, "vendor": d.vendor,
                                              "username": d.username, "enabled": d.enabled} for d in devs]}


@router.post("/credentials")
def credential_change(data: CredChange, db: Session = Depends(get_db), user=Depends(require_permission("devices.credentials"))):
    """Change the login NCM uses on many devices. With verify, the new login is tried first and saved only where it works."""
    from app.services import credentials
    devs = _matched(db, data)
    if not devs:
        raise HTTPException(400, "No devices match")
    try:
        run = credentials.start([{"id": d.id, "hostname": d.hostname, "site": d.site} for d in devs],
                                data.new_username, data.new_password, data.verify, user.username)
    except RuntimeError as exc:
        raise HTTPException(409, str(exc))
    what = ", ".join(x for x in (f"username={data.new_username}" if data.new_username else "",
                                 "password" if data.new_password else "") if x)
    scope = ";".join(f"{k}={v}" for k, v in (("all", data.all or None), ("current_username", data.current_username),
                                             ("site", data.site), ("vendor", data.vendor),
                                             ("ids", len(data.device_ids) if data.device_ids else None)) if v)
    record_audit(db, user, "DEVICE_CREDENTIALS_BULK", "device", "bulk",
                 details=f"{len(devs)} devices; changed {what}; {scope}; {'verify first' if data.verify else 'saved without test'}")
    return {k: v for k, v in run.items() if k != "results"}


@router.get("/credentials/run/{run_id}")
def credential_run(run_id: str, user=Depends(require_permission("devices.credentials"))):
    from app.services import credentials
    r = credentials.get(run_id)
    if not r:
        raise HTTPException(404, "Run not found")
    return r
