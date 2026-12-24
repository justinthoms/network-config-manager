# Copyright (c) 2026 Justin Thomas. Licensed under the MIT License (see LICENSE).
# Network Config Manager™ and NCM™ are trademarks of Justin Thomas.

"""Regression tests for the 2.9.0 security review."""
import json
import threading
import time

import pytest
from fake_ios import FakeIOS

from app.services import portops, runstate, vlanops
from app.services.ai_review import mask_secrets

S = "S3cretXyz"
SECRET_LINES = f"""snmp-server community {S} RO
snmp-server host 10.1.1.1 version 2c {S}
snmp-server host 10.1.1.1 {S}
snmp-server host 10.1.1.1 vrf MGMT version 2c {S}
snmp-server host 10.1.1.1 traps version 2c {S} udp-port 162
snmp-server host inside 1.1.1.1 community {S} version 2c
snmp-server user bob grp v3 auth sha {S} priv aes 128 {S}
username bob privilege 15 password 0 {S}
enable secret 5 {S}
 neighbor 10.1.1.1 password 7 {S}
 ip ospf message-digest-key 1 md5 7 {S}
 pre-shared-key local {S}
 standby 1 authentication md5 key-string {S}
 standby 1 authentication {S}
 vrrp 1 authentication text {S}
 ip nhrp authentication {S}
 wpa-psk ascii 0 {S}
 cts manual sap pmk {S}
 key-octet-string {S} cryptographic-algorithm aes
snmp-agent target-host trap address udp-domain 10.1.1.1 params securityname {S} v2c
snmp-agent target-host trap address udp-domain 10.1.1.1 params securityname cipher {S}
 ospf authentication-mode md5 1 cipher {S}
set snmp trap-group {S} targets 10.1.1.1
set snmp v3 usm local-engine user bob authentication-sha authentication-password {S}
set snmp v3 usm local-engine user bob authentication-sha authentication-key {S}
set snmp v3 usm local-engine user bob privacy-aes128 privacy-key {S}
        set auth-pwd ENC {S}
        set priv-pwd ENC {S}
password manager user-name "admin" sha1 "{S}"
tacacs-server key ciphertext {S}
user admin group administrators password ciphertext {S}
<phash>{S}</phash>
<key>{S}</key>
<snmp-community-string>{S}</snmp-community-string>
<secret>{S}</secret>
set mgt-config users admin phash {S}
set deviceconfig system snmp-setting access-setting version v2c snmp-community-string {S}
configure snmp add community readonly {S}
configure account admin encrypted "{S}"
/ip ipsec identity add peer=p secret={S}""".splitlines()


@pytest.mark.parametrize("line", SECRET_LINES)
def test_secrets_are_masked(line):
    assert S not in mask_secrets(line)


def test_ordinary_lines_stay_readable():
    for line in ("interface GigabitEthernet1/0/1", " switchport trunk allowed vlan 10,20", " description uplink to core",
                 "ip route 0.0.0.0 0.0.0.0 10.0.0.1", "snmp-server host 10.1.1.1 traps", "<hostname>FW1</hostname>",
                 " standby 1 ip 10.0.0.1", "set interfaces ge-0/0/1 unit 0 family inet address 10.0.0.1/24"):
        assert mask_secrets(line) == line


def _routes():
    """(METHOD, path with 1 for every parameter, path template) for every documented route."""
    import re
    from app.main import app
    for path, ops in app.openapi()["paths"].items():
        for m in ops:
            yield m.upper(), re.sub(r"\{[^}]+\}", "1", path), path


def test_every_route_needs_a_sign_in(client):
    public = {"/api/auth/login", "/api/meta/vendors", "/api/meta/vendor-logos", "/"}
    todo = [r for r in _routes() if r[2] not in public]
    assert len(todo) > 100
    for m, path, tpl in todo:
        assert client.request(m, path).status_code == 401, (m, tpl)


def test_viewer_cannot_change_anything(client, make_user):
    _, viewer = make_user("viewer")
    own = {"/api/auth/me", "/api/auth/logout-all", "/api/auth/login", "/api/ui/appearance", "/api/health/command-policy/check"}
    todo = [r for r in _routes() if r[0] != "GET" and r[2] not in own]
    assert len(todo) > 50
    for m, path, tpl in todo:                     # 422: the empty body was refused before the role was looked at
        assert client.request(m, path, headers=viewer).status_code in (403, 422), (m, tpl)


@pytest.fixture
def dev(client, super_admin):
    made = []

    def _mk(**kw):
        body = {"hostname": f"AUD-{len(made)}", "management_ip": "192.0.2.5", "vendor": "cisco", "username": "u",
                "password": "device-pass", **kw}
        r = client.post("/api/devices/", headers=super_admin, json=body)
        assert r.status_code == 200, r.text
        made.append(r.json()["id"])
        return made[-1]
    yield _mk
    for i in made:
        client.delete(f"/api/devices/{i}", headers=super_admin)


def test_operator_cannot_send_a_saved_password_elsewhere(client, make_user, dev):
    did = dev()
    _, op = make_user("operator")
    url = f"/api/devices/{did}"
    for change in ({"management_ip": "198.51.100.66"}, {"ssh_port": 2222}, {"protocol": "telnet"}):
        assert client.patch(url, headers=op, json=change).status_code == 400
        assert client.patch(url, headers=op, json={**change, "password": "typed-again"}).status_code == 200
    assert client.patch(url, headers=op, json={"site": "KOCHI"}).status_code == 200          # other edits as before
    _, adm = make_user("admin")
    assert client.patch(url, headers=adm, json={"management_ip": "192.0.2.6"}).status_code == 200


@pytest.mark.parametrize("bad", [{"hostname": "../../etc"}, {"hostname": "<img src=x>"}, {"hostname": "a\nb"}, {"hostname": ""},
                                 {"management_ip": "10.0.0.1 -oProxyCommand=x"}, {"management_ip": "a/b"}, {"username": "u\nroot"}])
def test_device_input_is_checked(client, super_admin, bad):
    body = {"hostname": "AUD-X", "management_ip": "192.0.2.5", "vendor": "cisco", "username": "u", "password": "p", **bad}
    assert client.post("/api/devices/", headers=super_admin, json=body).status_code == 422


def test_default_admin_does_not_come_back(client, super_admin, db):
    from app.core.database import init_db
    from app.core.security import hash_password
    from app.models.user import User
    admin = db.query(User).filter(User.username == "admin").one()
    other = User(username="boss2", password_hash=hash_password("Xy-12345-abc"), role="super_admin", is_active=True)
    db.add(other)
    admin.username = "renamed-admin"
    db.commit()
    try:
        init_db()
        assert db.query(User).filter(User.username == "admin").first() is None
        admin.username, admin.role = "admin", "admin"                 # demoted on purpose: stays demoted
        db.commit()
        init_db()
        db.expire_all()
        assert db.query(User).filter(User.username == "admin").one().role == "admin"
    finally:
        db.query(User).filter(User.username == "admin").update({"role": "super_admin"})
        admin.username, admin.role = "admin", "super_admin"
        db.delete(other)
        db.commit()


def test_ai_key_and_address_rules(client, super_admin, make_user):
    base = {"name": "x", "kind": "custom", "api_key": "sk-123456789012", "default_model": "m"}
    _, op = make_user("operator")
    assert client.post("/api/ai/providers", headers=op, json={**base, "base_url": "http://127.0.0.1:8000"}).status_code == 403
    for hdr in (op, super_admin):
        r = client.post("/api/ai/probe/models", headers=hdr, json={"kind": "custom", "base_url": "http://169.254.169.254/latest"})
        assert r.status_code == 400 and "not allowed" in r.text
    p = client.post("/api/ai/providers", headers=super_admin, json={**base, "base_url": "http://127.0.0.1:9", "shared": True}).json()
    url = f"/api/ai/providers/{p['id']}"
    assert client.patch(url, headers=super_admin, json={"base_url": "http://127.0.0.1:10"}).status_code == 400
    assert client.patch(url, headers=super_admin, json={"base_url": "http://127.0.0.1:10", "api_key": "sk-new-1234567"}).status_code == 200
    client.delete(url, headers=super_admin)


def test_deleted_user_leaves_nothing_behind(client, super_admin, db):
    from app.models.ai_provider import AIProvider
    from app.models.user import User
    body = {"username": "leaver", "password": "Tmp-Pass-98765", "role": "operator"}
    uid = client.post("/api/users/", headers=super_admin, json=body).json()["id"]
    v1 = db.get(User, uid).token_version
    db.add(AIProvider(name="mine", kind="custom", base_url="https://x.example", owner_id=uid, enabled=True))
    db.commit()
    assert client.delete(f"/api/users/{uid}", headers=super_admin).status_code == 204
    assert db.query(AIProvider).filter(AIProvider.owner_id == uid).count() == 0
    uid2 = client.post("/api/users/", headers=super_admin, json=body).json()["id"]
    db.expire_all()
    assert db.get(User, uid2).token_version != v1                       # an old token does not fit the new account
    client.delete(f"/api/users/{uid2}", headers=super_admin)


def test_run_state_is_shared_between_workers():
    run = {"id": "abc", "finished_at": None, "done": 1}
    runstate.flush("t", lambda: run)
    assert runstate.running("t")["done"] == 1 and runstate.load("t", "other") is None
    run["finished_at"] = "now"
    runstate.flush("t", lambda: run)
    assert runstate.running("t") is None and runstate.load("t", "abc")["finished_at"] == "now"


def test_login_change_in_another_worker_blocks_a_second_one(client, super_admin, dev):
    did = dev()
    runstate.flush("credentials", lambda: {"id": "other", "finished_at": None, "results": []})
    body = {"device_ids": [did], "new_password": "x", "verify": False}
    try:
        assert client.post("/api/devices/credentials", headers=super_admin, json=body).status_code == 409
        assert client.get("/api/devices/credentials/run/other", headers=super_admin).json()["id"] == "other"
    finally:
        runstate.flush("credentials", lambda: {"id": "other", "finished_at": "now", "results": []})


def test_old_switches_can_still_connect():
    import paramiko
    assert "diffie-hellman-group14-sha1" in paramiko.Transport._preferred_kex and "ssh-rsa" in paramiko.Transport._preferred_keys


# ── port changes over a real SSH session ──

G10, G11 = "GigabitEthernet1/0/10", "GigabitEthernet1/0/11"
A = ["description failed-link to CUST-A", "switchport trunk allowed vlan 10,20", "switchport mode trunk"]
B = ["description spare", "switchport access vlan 99", "switchport mode access", "shutdown"]


@pytest.fixture
def switch(client, super_admin, dev):
    made = []

    def _mk(**kw):
        sw = FakeIOS({G10: A, G11: B}, **kw)
        made.append(sw)
        did = dev(hostname=f"SSH-{sw.port}", management_ip="127.0.0.1", ssh_port=sw.port)
        r = client.post(f"/api/backups/{did}/run", headers=super_admin)
        assert r.status_code == 200, r.text
        client.put("/api/vlans/settings", headers=super_admin, json={"write_enabled": True})
        return sw, did
    yield _mk
    client.put("/api/vlans/settings", headers=super_admin, json={"write_enabled": False})
    for sw in made:
        sw.close()


def _plan(client, hdr, did, op="move", **kw):
    r = client.post("/api/ports/plan", headers=hdr, json={"device_id": did, "op": op, "source": G10, "target": G11, **kw})
    assert r.status_code == 200 and r.json()["preview"]["ok"], r.text
    return r.json()


def _do(client, hdr, j, what):
    return client.post(f"/api/ports/jobs/{j['id']}/{what}", headers=hdr, json={"confirm": G11})


def test_move_and_rollback_over_ssh(client, super_admin, switch):
    sw, did = switch()
    j = _plan(client, super_admin, did)
    r = _do(client, super_admin, j, "push").json()
    assert r["status"] == "done", r["results"]
    assert sorted(sw.ports[G11]) == sorted(A) and sw.ports[G10] == [] and sw.saves == 1
    assert _do(client, super_admin, j, "push").status_code in (400, 409)              # never twice
    r = _do(client, super_admin, j, "rollback").json()
    assert r["status"] == "rolled_back", r["results"]
    assert sorted(sw.ports[G10]) == sorted(A) and sorted(sw.ports[G11]) == sorted(B)


def test_swap_over_ssh(client, super_admin, switch):
    sw, did = switch()
    assert _do(client, super_admin, _plan(client, super_admin, did, "swap"), "push").json()["status"] == "done"
    assert sorted(sw.ports[G10]) == sorted(B) and sorted(sw.ports[G11]) == sorted(A)


def test_rejected_command_stops_and_is_not_saved(client, super_admin, switch):
    sw, did = switch(reject="switchport trunk allowed vlan 10,20")
    j = _plan(client, super_admin, did)
    r = _do(client, super_admin, j, "push").json()
    assert r["status"] == "failed" and sw.saves == 0 and r["can_rollback"]
    assert "switchport mode trunk" not in sw.commands and f"default interface {G10}" not in sw.commands


def test_rollback_does_not_undo_a_later_change(client, super_admin, switch):
    sw, did = switch()
    j = _plan(client, super_admin, did)
    assert _do(client, super_admin, j, "push").json()["status"] == "done"
    sw.ports[G11].append("storm-control broadcast level 5.00")                       # someone else, afterwards
    r = _do(client, super_admin, j, "rollback").json()
    assert r["status"] == "done" and "changed again" in r["results"]["rollback"]["error"]
    assert "storm-control broadcast level 5.00" in sw.ports[G11]


def test_no_rollback_when_nothing_was_pushed(client, super_admin, switch):
    sw, did = switch()
    j = _plan(client, super_admin, did)
    sw.ports[G11].append("switchport nonegotiate")
    r = _do(client, super_admin, j, "push").json()
    assert r["status"] == "failed" and not r["can_rollback"] and not any(c.startswith("conf") for c in sw.commands)
    assert _do(client, super_admin, j, "rollback").status_code == 400


def test_copy_rollback_leaves_the_source_alone(client, super_admin, switch, db):
    from app.models.port_job import PortJob
    _, did = switch()
    j = _plan(client, super_admin, did, "copy")
    raw = json.loads(db.get(PortJob, j["id"]).preview)
    assert not any(G10 in str(c) for s in raw["_rollback"] for c in s)


def test_two_clicks_push_once(client, super_admin, switch, monkeypatch):
    sw, did = switch()
    j = _plan(client, super_admin, did)
    calls, real = [], portops.run

    def slow(*a, **k):
        calls.append(1)
        time.sleep(0.5)
        return real(*a, **k)
    monkeypatch.setattr(portops, "run", slow)
    out = []
    ts = [threading.Thread(target=lambda: out.append(_do(client, super_admin, j, "push").status_code)) for _ in range(4)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert len(calls) == 1 and out.count(200) == 1


def test_bulk_login_change_over_ssh(client, super_admin, switch):
    sw, did = switch(login=("u", "device-pass"))
    sw.login = ("netops", "Rotated-1")                                               # changed on the switch
    r = client.post("/api/devices/credentials", headers=super_admin,
                    json={"device_ids": [did], "new_username": "netops", "new_password": "wrong"}).json()
    for good in (False, True):
        for _ in range(400):
            s = client.get(f"/api/devices/credentials/run/{r['id']}", headers=super_admin).json()
            if s["finished_at"]:
                break
            time.sleep(0.1)
        assert (s["updated"], s["kept"]) == ((1, 0) if good else (0, 1)), s
        if not good:
            r = client.post("/api/devices/credentials", headers=super_admin,
                            json={"device_ids": [did], "new_username": "netops", "new_password": "Rotated-1"}).json()
    assert client.post(f"/api/backups/{did}/run", headers=super_admin).json()["success"]


def test_error_word_in_a_vlan_name_is_not_a_failure(monkeypatch, client, super_admin, dev):
    did = dev()
    monkeypatch.setattr(vlanops, "_send", lambda d, c: "SW1(config)#vlan 30\nSW1(config-vlan)#name failed-over\nSW1#")
    assert vlanops._work(did, ["vlan 30", "name failed-over"], False, False)["status"] == "ok"
    monkeypatch.setattr(vlanops, "_send", lambda d, c: "vlan 30\n% Invalid input detected\nSW1#")
    assert vlanops._work(did, ["vlan 30"], False, False)["status"] == "failed"
