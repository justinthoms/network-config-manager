# Copyright (c) 2026 Justin Thomas. Licensed under the MIT License (see LICENSE).
# Network Config Manager™ and NCM™ are trademarks of Justin Thomas.

"""Bulk login change (2.7.1): change the username/password NCM uses on many devices."""
import time

import pytest

from app.core.crypto import decrypt_secret
from app.models.device import Device


def _add(client, hdr, name, user="user1", site="KCH"):
    r = client.post("/api/devices/", headers=hdr, json={"hostname": name, "management_ip": "192.0.2.20", "vendor": "cisco",
                                                         "username": user, "password": "old-pass", "site": site})
    assert r.status_code == 200, r.text
    return r.json()["id"]


def _wait(client, hdr, run_id):
    for _ in range(100):
        r = client.get(f"/api/devices/credentials/run/{run_id}", headers=hdr).json()
        if r["finished_at"]:
            return r
        time.sleep(0.05)
    raise AssertionError("run did not finish")


@pytest.fixture
def devs(client, super_admin):
    ids = [_add(client, super_admin, f"cred-a{i}") for i in range(3)] + [_add(client, super_admin, "cred-b0", user="admin", site="TVM")]
    yield ids
    for i in ids:
        client.delete(f"/api/devices/{i}", headers=super_admin)


def test_verify_saves_only_where_login_works(client, super_admin, devs, db, monkeypatch):
    seen = []

    def fake(probe):
        seen.append((probe.hostname, probe.username, decrypt_secret(probe.password_encrypted)))
        return {"success": probe.hostname != "cred-a2", "message": "Authentication failed" if probe.hostname == "cred-a2" else "ok"}
    monkeypatch.setattr("app.services.network.test_connection", fake)

    p = client.post("/api/devices/credentials/preview", headers=super_admin, json={"current_username": "user1"}).json()
    assert p["count"] == 3 and {d["hostname"] for d in p["devices"]} == {"cred-a0", "cred-a1", "cred-a2"}
    names = {u["username"]: u["devices"] for u in client.get("/api/devices/credentials/usernames", headers=super_admin).json()}
    assert names["user1"] >= 3

    r = client.post("/api/devices/credentials", headers=super_admin,
                    json={"current_username": "user1", "new_username": "user", "new_password": "N3w-Pass!", "verify": True})
    assert r.status_code == 200, r.text
    assert "N3w-Pass" not in r.text
    run = _wait(client, super_admin, r.json()["id"])
    assert run["updated"] == 2 and run["kept"] == 1
    assert all(u == "user" and pw == "N3w-Pass!" for _, u, pw in seen)          # the new login was tried
    db.expire_all()
    rows = {d.hostname: d for d in db.query(Device).filter(Device.id.in_(devs))}
    assert rows["cred-a0"].username == "user" and decrypt_secret(rows["cred-a0"].password_encrypted) == "N3w-Pass!"
    assert rows["cred-a2"].username == "user1" and decrypt_secret(rows["cred-a2"].password_encrypted) == "old-pass"  # kept
    assert rows["cred-b0"].username == "admin"                                     # not matched


def test_save_without_test_password_only(client, super_admin, devs, db, monkeypatch):
    monkeypatch.setattr("app.services.network.test_connection", lambda p: pytest.fail("should not test"))
    r = client.post("/api/devices/credentials", headers=super_admin, json={"site": "TVM", "new_password": "Only-Pass", "verify": False})
    run = _wait(client, super_admin, r.json()["id"])
    assert run["updated"] == 1
    db.expire_all()
    d = db.get(Device, devs[3])
    assert d.username == "admin" and decrypt_secret(d.password_encrypted) == "Only-Pass"


def test_rules(client, super_admin, make_user, devs):
    # a filter is required, and something to change
    assert client.post("/api/devices/credentials", headers=super_admin, json={"new_password": "x"}).status_code == 422
    assert client.post("/api/devices/credentials", headers=super_admin, json={"all": True}).status_code == 422
    assert client.post("/api/devices/credentials", headers=super_admin,
                       json={"current_username": "nobody-uses-this", "new_password": "x"}).status_code == 400
    # operators and viewers cannot; admins can
    _, op = make_user("operator")
    assert client.post("/api/devices/credentials/preview", headers=op, json={"all": True}).status_code == 403
    _, adm = make_user("admin")
    assert client.post("/api/devices/credentials/preview", headers=adm, json={"all": True}).status_code == 200
