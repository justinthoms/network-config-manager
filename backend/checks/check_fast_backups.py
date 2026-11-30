# Copyright (c) 2026 Justin Thomas. Licensed under the MIT License (see LICENSE).
# Network Config Manager™ and NCM™ are trademarks of Justin Thomas.

"""Faster backups (2.5): fast Netmiko mode with slow fallback, parallel bulk runs, SQLite WAL."""
import time

from app.services import backup, bulk
from app.services.network import netmiko_params


class _Dev:
    id, vendor, management_ip, username, ssh_port, protocol, hostname = 1, "cisco", "192.0.2.9", "u", 22, "ssh", "sw-fast"
    password_encrypted = None


def test_fast_mode_is_default(monkeypatch):
    monkeypatch.setattr("app.services.network.decrypt_secret", lambda x: "pw")
    p = netmiko_params(_Dev())
    assert p["fast_cli"] is True and netmiko_params(_Dev(), fast=False)["fast_cli"] is False


def test_backup_retries_once_in_slow_mode(client, super_admin, device, db, monkeypatch):
    from app.models.device import Device
    seen = []

    class Conn:
        def disconnect(self): pass

    def fake_connect(**kw):
        seen.append(kw["fast_cli"])
        if kw["fast_cli"]:
            raise TimeoutError("pattern not detected")
        return Conn()
    monkeypatch.setattr(backup, "ConnectHandler", fake_connect)
    monkeypatch.setattr(backup, "_get_config", lambda d, c: "hostname sw\n" + "interface x\n" * 20)
    r = backup.run_backup(db.get(Device, device["id"]), db)
    assert r["success"] and seen == [True, False]

    seen.clear()
    def auth_fail(**kw):
        seen.append(kw["fast_cli"]); raise RuntimeError("Authentication failed.")
    monkeypatch.setattr(backup, "ConnectHandler", auth_fail)
    r = backup.run_backup(db.get(Device, device["id"]), db)
    assert not r["success"] and seen == [True]          # a wrong password is not tried twice


def test_bulk_runs_devices_in_parallel(client, super_admin, db, monkeypatch):
    from app.models.device import Device
    from app.core.crypto import encrypt_secret
    ids = []
    for i in range(24):
        d = Device(hostname=f"bulk-{i}", management_ip="192.0.2.20", vendor="cisco", username="u",
                   password_encrypted=encrypt_secret("x"), enabled=True)
        db.add(d); db.commit(); ids.append(d.id)

    def slow_backup(dev, s):
        time.sleep(0.25)
        return {"success": True, "changed": dev.id % 2 == 0}
    monkeypatch.setattr("app.services.backup.run_backup", slow_backup)
    monkeypatch.setattr(bulk, "concurrency", lambda: 12)
    r = client.post("/api/backups/run-all", headers=super_admin, json={"device_ids": ids})
    assert r.status_code == 200, r.text
    run_id = r.json()["id"]
    for _ in range(100):
        st = client.get(f"/api/backups/run-all/{run_id}", headers=super_admin).json()
        if st["finished_at"]:
            break
        time.sleep(0.1)
    assert st["ok"] == 24 and st["failed"] == 0 and st["workers"] == 12
    assert st["seconds"] < 24 * 0.25 / 3           # one by one would take 6 s
    for i in ids:
        db.delete(db.get(Device, i))
    db.commit()


def test_sqlite_uses_wal():
    from app.core.database import engine
    if engine.url.get_backend_name() != "sqlite":
        return
    with engine.connect() as c:
        assert c.exec_driver_sql("PRAGMA journal_mode").scalar().lower() == "wal"
