# Copyright (c) 2026 Justin Thomas. Licensed under the MIT License (see LICENSE).
# Network Config Manager™ and NCM™ are trademarks of Justin Thomas.

"""SSH host keys and Telegram alerts (2.10)."""
import json
from types import SimpleNamespace

import httpx
import paramiko
import pytest

from app.models.health import HealthCheck
from app.services import alerts, hostkeys
from app.services import settings_store as store
from checks.fake_ios import FakeIOS

G1 = "GigabitEthernet1/0/1"
TOKEN = "123456789:AAabcdefghijklmnopqrstuvwxyz0123456"


@pytest.fixture
def sw(client, super_admin):
    s = FakeIOS({G1: ["description a"]})
    did = client.post("/api/devices/", headers=super_admin, json={"hostname": "KEY-SW", "management_ip": "127.0.0.1", "vendor": "cisco", "site": "KOCHI",
                                                                 "username": "u", "password": "device-pass", "ssh_port": s.port}).json()["id"]
    yield s, did
    client.delete(f"/api/devices/{did}", headers=super_admin)
    s.close()


def _dev(client, h, did):
    return next(d for d in client.get("/api/devices/", headers=h).json() if d["id"] == did)


def test_changed_key_stops_before_the_password(client, super_admin, make_user, sw):
    s, did = sw
    run = lambda: client.post(f"/api/backups/{did}/run", headers=super_admin).json()  # noqa: E731
    keys = lambda: client.get(f"/api/devices/{did}/host-key", headers=super_admin).json()  # noqa: E731
    assert _dev(client, super_admin, did)["host_key"] is None
    assert run()["success"] and _dev(client, super_admin, did)["host_key"] == "trusted"
    old_key, first = s.key, keys()["trusted"][0]["fingerprint"]
    assert run()["success"]

    s.key = paramiko.RSAKey.generate(2048)
    n = len(s.logins)
    r = run()
    assert not r["success"] and "SSH key of this device has changed" in r["error"]
    assert len(s.logins) == n                                  # no password was sent, not even in the slow retry
    t = client.post(f"/api/devices/{did}/test", headers=super_admin).json()
    assert t["host_key_changed"] and len(s.logins) == n
    assert _dev(client, super_admin, did)["host_key"] == "changed"
    assert "KEY-SW" in client.get("/api/security/status", headers=super_admin).text

    fp = keys()["new"]["fingerprint"]
    url = f"/api/devices/{did}/host-key"
    assert client.post(url, headers=make_user("operator")[1], json={"action": "replace", "fingerprint": fp}).status_code == 403
    assert client.post(url, headers=super_admin, json={"action": "replace", "fingerprint": first}).status_code == 409
    assert client.post(url, headers=super_admin, json={"action": "replace", "fingerprint": fp}).status_code == 200
    assert run()["success"] and [k["fingerprint"] for k in keys()["trusted"]] == [fp]

    # two devices behind one address: both keys are fine
    s.key = old_key
    assert not run()["success"]
    client.post(url, headers=super_admin, json={"action": "add", "fingerprint": first})
    assert run()["success"]
    # an edit of the address forgets the keys, other edits do not
    client.patch(f"/api/devices/{did}", headers=super_admin, json={"site": "TSR"})
    assert len(keys()["trusted"]) == 2
    client.patch(f"/api/devices/{did}", headers=super_admin, json={"management_ip": "127.0.0.2"})
    assert keys()["trusted"] == []


def test_known_key_type_is_asked_for_first():
    import socket
    a, b = socket.socketpair()
    t = hostkeys._prefer([{"type": "ssh-rsa", "key": "x"}])(a)
    assert t.get_security_options().key_types[0].startswith("rsa-sha2")
    t.close()
    b.close()


def test_every_connection_checks_the_key():
    import pathlib
    app = pathlib.Path(hostkeys.__file__).parents[1]
    direct = [p.name for p in app.rglob("*.py") if "ConnectHandler(" in p.read_text() or "SSHClient(" in p.read_text()]
    assert direct == []


# ── Telegram ──

@pytest.fixture
def tg(client, super_admin, db, monkeypatch):
    sent = []

    def post(url, json=None, timeout=None):
        sent.append((url, json))
        if url.endswith("getUpdates"):
            return httpx.Response(200, json={"ok": True, "result": [{"message": {"chat": {"id": -100123, "title": "NOC", "type": "supergroup"}}},
                                                                    {"message": {"chat": {"id": 55, "first_name": "Justin", "type": "private"}}}]})
        if json.get("chat_id") == "999":
            return httpx.Response(400, json={"ok": False, "description": "Bad Request: chat not found"})
        return httpx.Response(200, json={"ok": True, "result": {}})
    monkeypatch.setattr(alerts.httpx, "post", post)
    monkeypatch.setattr(alerts, "COLLECT", 3600)               # the test sends with flush()
    yield sent
    client.put("/api/alerts", headers=super_admin, json={"enabled": False, "token": "", "chats": []})
    if alerts._timer:
        alerts._timer.cancel()
        alerts._timer = None
    alerts._queue.clear()


def _texts(sent):
    out = [b["text"] for u, b in sent if u.endswith("sendMessage")]
    sent.clear()
    return out


def test_settings(client, super_admin, make_user, tg):
    put = lambda b, h=super_admin: client.put("/api/alerts", headers=h, json=b)  # noqa: E731
    assert client.get("/api/alerts", headers=make_user("operator")[1]).status_code == 403
    assert put({"enabled": True}).status_code == 400
    assert put({"token": "https://evil.example/x"}).status_code == 400 and put({"chats": ["x y"]}).status_code == 400
    r = put({"token": TOKEN, "chats": ["-100123", "-100123"], "events": ["backup", "nonsense"]})
    assert r.json()["chats"] == ["-100123"] and TOKEN not in r.text and [e["id"] for e in r.json()["events"] if e["on"]] == ["backup"]
    assert {c["name"] for c in client.post("/api/alerts/chats", headers=super_admin, json={}).json()["chats"]} == {"NOC", "Justin"}
    assert client.post("/api/alerts/test", headers=super_admin).status_code == 200
    put({"chats": ["999"]})
    r = client.post("/api/alerts/test", headers=super_admin)
    assert r.status_code == 502 and "chat not found" in r.text and TOKEN not in r.text


def test_events_once_and_recovery(client, super_admin, sw, tg, db):
    s, did = sw
    client.put("/api/alerts", headers=super_admin, json={"token": TOKEN, "chats": ["55"], "events": list(alerts.EVENTS)})
    client.put("/api/alerts", headers=super_admin, json={"enabled": True})
    run = lambda: client.post(f"/api/backups/{did}/run", headers=super_admin).json()  # noqa: E731
    from app.services import bulk
    assert run()["success"]
    alerts.flush()
    assert _texts(tg) == []                                    # the first backup is not a change
    s.ports[G1].append("snmp-server community VerySecret77 RO")
    s.editor = "rahul<b>"
    assert run()["success"]
    alerts.flush()
    (t,) = _texts(tg)
    assert "Configuration changed" in t and "KEY-SW" in t and "KOCHI" in t and "+1" in t and "rahul&lt;b&gt;" in t
    assert "not saved" in t and "VerySecret77" not in t
    # a device that stays failed is reported once, then when it works again
    good, s.login = s.login, ("u", "other")
    bulk._one(did), bulk._one(did)
    alerts.flush()
    (t,) = _texts(tg)
    assert t.count("KEY-SW") == 1 and "Backup failed" in t and "device-pass" not in t
    bulk._one(did)
    alerts.flush()
    assert _texts(tg) == []
    s.login = good
    bulk._one(did)
    alerts.flush()
    (t,) = _texts(tg)
    assert "Working again" in t
    # a changed key has its own alert, not also "backup failed"
    s.key = paramiko.RSAKey.generate(2048)
    bulk._one(did), bulk._one(did)
    alerts.flush()
    (t,) = _texts(tg)
    assert t.count("KEY-SW") == 1 and "SSH key changed" in t


def test_health_alerts(client, super_admin, sw, tg, db):
    _, did = sw
    from app.models.device import Device
    client.put("/api/alerts", headers=super_admin, json={"token": TOKEN, "chats": ["55"], "events": ["health"]})
    client.put("/api/alerts", headers=super_admin, json={"enabled": True})
    d = db.get(Device, did)
    row = lambda st, text="": HealthCheck(device_id=did, status=st, summary=json.dumps({"issues": [{"severity": "critical", "text": text}]}))  # noqa: E731
    for st in ("critical", "critical", "ok", "ok"):
        alerts.after_health(db, d, row(st, "CPU usage is 97%"))
    alerts.flush()
    (t,) = _texts(tg)
    assert t.count("CPU usage is 97%") == 1 and t.count("Working again") == 1


def test_long_messages_stay_valid():
    rows = [(k, f"SW-{i:04d}", "SITE", "x" * 190 + "<&") for k in alerts.EVENTS for i in range(300)]
    t = alerts.compose(rows)
    assert len(t) <= 4096 and t.count("<b>") == t.count("</b>") and "more, see NCM" in alerts.compose(rows[:300])


def test_off_means_nothing_is_queued(db):
    store.set(db, alerts.K_ON, "0")
    alerts.notify(db, "backup", SimpleNamespace(hostname="A", site="B"), "x")
    assert not alerts._queue
