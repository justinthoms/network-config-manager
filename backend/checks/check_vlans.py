# Copyright (c) 2026 Justin Thomas. Licensed under the MIT License (see LICENSE).
# Network Config Manager™ and NCM™ are trademarks of Justin Thomas.

"""VLAN map and provisioning (2.5)."""
from pathlib import Path

import pytest

from app.core.config import settings
from app.services import vlanops
from app.services.vlanparse import parse_config, parse_neighbors, carries, port_key

CISCO = """hostname CORE-1
vtp mode transparent
spanning-tree mode rapid-pvst
vlan 10
 name USERS
!
interface GigabitEthernet1/0/1
 description to ACC-1
 switchport mode trunk
 switchport trunk allowed vlan 10,20
!
interface GigabitEthernet1/0/2
 switchport mode access
 switchport access vlan 10
!
interface GigabitEthernet1/0/3
 switchport mode trunk
"""
HUAWEI = """sysname ACC-1
vlan batch 10 20 50
interface GigabitEthernet0/0/1
 description to CORE-1
 port link-type hybrid
 port hybrid tagged vlan 10 20
 port hybrid pvid vlan 1
interface GigabitEthernet0/0/5
 port link-type access
 port default vlan 50
interface GigabitEthernet0/0/6
 port link-type access
"""


def test_parsers_multi_vendor_and_hybrid():
    c = parse_config("cisco", CISCO)
    p = {x["name"]: x for x in c["ports"]}
    assert p["GigabitEthernet1/0/1"]["mode"] == "trunk" and p["GigabitEthernet1/0/1"]["allowed"] == [10, 20]
    assert p["GigabitEthernet1/0/3"]["allowed"] == "all" and c["stp"]["vtp"] == "transparent"
    h = parse_config("huawei", HUAWEI)
    hp = {x["name"]: x for x in h["ports"]}
    assert hp["GigabitEthernet0/0/1"]["mode"] == "hybrid" and carries(hp["GigabitEthernet0/0/1"], 20) == "tagged"
    assert hp["GigabitEthernet0/0/5"]["access"] == 50 and hp["GigabitEthernet0/0/6"]["access"] == 1
    cw = parse_config("h3c", "interface GigabitEthernet1/0/1\n port link-type hybrid\n port hybrid vlan 30 40 tagged\n port hybrid vlan 99 untagged\n")
    assert carries(cw["ports"][0], 40) == "tagged" and carries(cw["ports"][0], 99) == "untagged"
    assert port_key("GE0/0/1") == port_key("GigabitEthernet0/0/1") == port_key("Gi0/0/1")
    nb = parse_neighbors("huawei", ["GigabitEthernet0/0/1 has 1 neighbor(s):\nPort ID        :Gi1/0/1\nSystem name    :core-1.lab\n"])
    assert nb == [{"local": "GigabitEthernet0/0/1", "remote_name": "core-1", "remote_port": "Gi1/0/1"}]


@pytest.fixture
def lab(client, super_admin, db):
    from app.models.backup import Backup
    root = Path(settings.backup_root); root.mkdir(parents=True, exist_ok=True)
    ids = {}
    for host, vendor, text in (("CORE-1", "cisco", CISCO), ("ACC-1", "huawei", HUAWEI)):
        r = client.post("/api/devices/", headers=super_admin, json={"hostname": host, "management_ip": "192.0.2.1",
                        "vendor": vendor, "username": "u", "password": "device-pass"})
        assert r.status_code == 200, r.text
        did = r.json()["id"]; ids[host] = did
        b = Backup(device_id=did, status="SUCCESS"); db.add(b); db.commit()
        f = root / f"vlan-{did}-{b.id}.conf"; f.write_text(text); b.file_path = str(f); db.commit()
    from app.services import settings_store as store
    store.set_json(db, vlanops.K_LINKS, {"at": "now", "links": [{"a": ids["CORE-1"], "a_name": "CORE-1", "a_port": "Gi1/0/1",
                                                                 "b": ids["ACC-1"], "b_name": "ACC-1", "b_port": "GE0/0/1"}]})
    yield ids
    store.set(db, vlanops.K_LINKS, None); store.set(db, vlanops.K_WRITE, None)
    for did in ids.values():
        client.delete(f"/api/devices/{did}", headers=super_admin)


def _plan(ids, **kw):
    return {"vlan": 300, "name": "CCTV", "devices": [
        {"id": ids["CORE-1"], "tagged": ["GigabitEthernet1/0/1"], "untagged": []},
        {"id": ids["ACC-1"], "tagged": ["GigabitEthernet0/0/1"], "untagged": ["GigabitEthernet0/0/5"]}], **kw}


def test_preview_builds_vendor_commands_in_two_phases(client, super_admin, lab):
    r = client.post("/api/vlans/preview", headers=super_admin, json=_plan(lab))
    assert r.status_code == 200, r.text
    d = r.json(); dev = {x["hostname"]: x for x in d["devices"]}
    assert d["ok"]
    assert "vlan 300" in dev["CORE-1"]["commands"] and " switchport trunk allowed vlan add 300" in dev["CORE-1"]["commands"]
    assert "port hybrid tagged vlan 300" in dev["ACC-1"]["phase1"]          # hybrid, not trunk syntax
    assert "port default vlan 300" in dev["ACC-1"]["phase2"]               # access port only in phase 2
    assert "port default vlan 50" in dev["ACC-1"]["rollback"] and "undo vlan 300" in dev["ACC-1"]["rollback"]
    assert any("moves from VLAN 50" in c["msg"] for c in d["checks"])
    assert not any("allowed vlan 300" in c for c in dev["CORE-1"]["commands"])  # never replaces the list


def test_unsafe_choices_are_errors(client, super_admin, lab):
    bad = {"vlan": 300, "devices": [{"id": lab["CORE-1"], "tagged": ["GigabitEthernet1/0/2"], "untagged": ["GigabitEthernet1/0/1"]}]}
    d = client.post("/api/vlans/preview", headers=super_admin, json=bad).json()
    msgs = " ".join(c["msg"] for c in d["checks"] if c["level"] == "error")
    assert not d["ok"] and "does not convert access ports" in msgs and "trunk port" in msgs
    assert client.post("/api/vlans/preview", headers=super_admin, json={"vlan": 1, "devices": [{"id": lab["CORE-1"]}]}).status_code == 400
    d = client.post("/api/vlans/preview", headers=super_admin, json={"vlan": 10, "devices": [{"id": lab["CORE-1"], "tagged": ["GigabitEthernet1/0/3"]}]}).json()
    assert any("already carries" in c["msg"] for c in d["checks"]) and d["devices"][0]["commands"] == []


def test_link_check_warns_when_far_end_missing(client, super_admin, lab):
    one = {"vlan": 300, "devices": [{"id": lab["CORE-1"], "tagged": ["GigabitEthernet1/0/1"]}]}
    d = client.post("/api/vlans/preview", headers=super_admin, json=one).json()
    assert any("not in this plan" in c["msg"] for c in d["checks"])
    p = client.post("/api/vlans/path", headers=super_admin, json={"endpoints": [lab["CORE-1"], lab["ACC-1"]]}).json()
    assert sorted(p["devices"]) == sorted(lab.values()) and len(p["links"]) == 1


def test_only_super_admin_changes_the_network(client, super_admin, make_user, lab):
    from app.core.rbac import has_permission
    for role in ("admin", "operator", "viewer"):
        assert not has_permission(role, "vlan.push") and not has_permission(role, "vlan.plan") and not has_permission(role, "vlan.manage")
    assert has_permission("super_admin", "vlan.push") and has_permission("admin", "vlan.discover")
    _, adm = make_user("admin")
    assert client.post("/api/vlans/preview", headers=adm, json=_plan(lab)).status_code == 403
    assert client.put("/api/vlans/settings", headers=adm, json={"write_enabled": True}).status_code == 403
    assert client.post("/api/vlans/lldp/enable", headers=adm, json={"device_ids": [lab["CORE-1"]], "confirm": "LLDP"}).status_code == 403
    client.put("/api/vlans/settings", headers=super_admin, json={"write_enabled": True})
    job = client.post("/api/vlans/preview", headers=super_admin, json=_plan(lab)).json()["job_id"]
    assert client.post(f"/api/vlans/jobs/{job}/push", headers=adm, json={"confirm": 300}).status_code == 403
    assert client.post(f"/api/vlans/jobs/{job}/rollback", headers=adm, json={"confirm": 300}).status_code == 403
    me = client.get("/api/auth/me", headers=adm).json()
    assert "vlan.push" not in me.get("permissions", []) and "vlan.view" in me.get("permissions", [])
    # the push engine itself refuses too
    class U: role = "admin"; username = "x"
    with pytest.raises(PermissionError):
        vlanops.lldp_enable(None, U(), [lab["CORE-1"]])


def test_push_guard_permissions_and_confirm(client, super_admin, make_user, lab):
    job = client.post("/api/vlans/preview", headers=super_admin, json=_plan(lab)).json()["job_id"]
    assert client.post(f"/api/vlans/jobs/{job}/push", headers=super_admin, json={"confirm": 300}).status_code == 403   # writes off
    _, op = make_user("operator")
    assert client.put("/api/vlans/settings", headers=op, json={"write_enabled": True}).status_code == 403
    assert client.put("/api/vlans/settings", headers=super_admin, json={"write_enabled": True}).status_code == 200
    assert client.post(f"/api/vlans/jobs/{job}/push", headers=op, json={"confirm": 300}).status_code == 403
    assert client.post(f"/api/vlans/jobs/{job}/push", headers=super_admin, json={"confirm": 299}).status_code == 400


def test_push_two_phases_then_rollback(client, super_admin, lab, monkeypatch, db):
    from app.models.backup import Backup
    sent = []
    after = {lab["CORE-1"]: CISCO.replace("allowed vlan 10,20", "allowed vlan 10,20,300"),
             lab["ACC-1"]: HUAWEI.replace("tagged vlan 10 20", "tagged vlan 10 20 300").replace("port default vlan 50", "port default vlan 300")}

    def fake_send(device, cmds):
        sent.append((device.hostname, list(cmds))); return "ok"

    def fake_backup(device, s):
        b = Backup(device_id=device.id, status="SUCCESS"); s.add(b); s.commit()
        f = Path(settings.backup_root) / f"vlan-{device.id}-{b.id}.conf"; f.write_text(after[device.id]); b.file_path = str(f); s.commit()
        return {"success": True, "backup_id": b.id}
    monkeypatch.setattr(vlanops, "_send", fake_send)
    monkeypatch.setattr("app.services.backup.run_backup", fake_backup)
    client.put("/api/vlans/settings", headers=super_admin, json={"write_enabled": True})
    job = client.post("/api/vlans/preview", headers=super_admin, json=_plan(lab)).json()["job_id"]
    r = client.post(f"/api/vlans/jobs/{job}/push", headers=super_admin, json={"confirm": 300})
    assert r.status_code == 200, r.text
    j = r.json()
    assert j["status"] == "done", j["results"]
    acc = [c for h, c in sent if h == "ACC-1"]
    assert len(acc) == 2 and "port default vlan 300" not in " ".join(acc[0]) and "port default vlan 300" in acc[1]
    r = client.post(f"/api/vlans/jobs/{job}/rollback", headers=super_admin, json={"confirm": 300})
    assert r.json()["status"] == "rolled_back"
    assert any("switchport trunk allowed vlan remove 300" in " ".join(c) for h, c in sent if h == "CORE-1")


def test_vtp_client_and_mst_mismatch():
    from app.services.vlanparse import stp_facts
    assert stp_facts("ios", "vtp mode client\n")["vtp"] == "client"
    f = stp_facts("ios", "spanning-tree mode mst\nspanning-tree mst configuration\n instance 1 vlan 300-310\n")
    assert f["mst"] and f["mst_map"][300] == 1


def test_lldp_state_per_vendor():
    from app.services.vlanops import lldp_state
    assert lldp_state("cisco", "hostname a\n")[0] is False
    assert lldp_state("cisco", "hostname a\nlldp run\n")[0] is True
    assert lldp_state("cisco_nxos", "feature lldp\n", ["% Invalid command at '^' marker."])[0] is False
    assert lldp_state("huawei", "sysname x\nundo lldp enable\n")[0] is False
    assert lldp_state("juniper", "set system host-name x\n")[0] is False
    assert lldp_state("arista", "hostname x\n")[0] is True
    assert lldp_state("cisco", "lldp run\n", ["% LLDP is not enabled"])[0] is False


def test_lldp_enable_manual_and_automatic(client, super_admin, lab, monkeypatch, db):
    from app.models.backup import Backup
    sent = []
    monkeypatch.setattr(vlanops, "_send", lambda d, c: (sent.append((d.hostname, list(c))), "ok")[1])

    def fake_backup(device, s):
        b = Backup(device_id=device.id, status="SUCCESS"); s.add(b); s.commit()
        f = Path(settings.backup_root) / f"lldp-{device.id}-{b.id}.conf"; f.write_text("lldp run\n" + (CISCO if device.vendor == "cisco" else HUAWEI))
        b.file_path = str(f); s.commit(); return {"success": True, "backup_id": b.id}
    monkeypatch.setattr("app.services.backup.run_backup", fake_backup)
    monkeypatch.setattr(vlanops, "rediscover_later", lambda seconds=40: None)
    # discovery sees LLDP off on the Cisco (no 'lldp run' in its backup)
    monkeypatch.setattr("app.services.network.run_show_commands",
                        lambda d, cmds: {"results": [{"command": c, "output": "% LLDP is not enabled" if d.vendor == "cisco" else "", "ok": True} for c in cmds]})
    r = client.post("/api/vlans/discover", headers=super_admin).json()
    assert [x["hostname"] for x in r["lldp_off"]] == ["CORE-1"] and r["lldp_enabled"] is None   # auto is off
    assert client.post("/api/vlans/lldp/enable", headers=super_admin, json={"device_ids": [lab["CORE-1"]], "confirm": "LLDP"}).status_code == 403
    client.put("/api/vlans/settings", headers=super_admin, json={"write_enabled": True})
    assert client.post("/api/vlans/lldp/enable", headers=super_admin, json={"device_ids": [lab["CORE-1"]], "confirm": "no"}).status_code == 400
    r = client.post("/api/vlans/lldp/enable", headers=super_admin, json={"device_ids": [lab["CORE-1"]], "confirm": "LLDP"}).json()
    assert r["ok"] == 1 and sent[-1] == ("CORE-1", ["lldp run"])
    assert client.get("/api/vlans/settings", headers=super_admin).json()["lldp_off"] == []
    # automatic: turned on during discovery
    sent.clear()
    client.put("/api/vlans/settings", headers=super_admin, json={"lldp_auto": True})
    r = client.post("/api/vlans/discover", headers=super_admin).json()
    assert r["lldp_enabled"]["ok"] == 1 and sent == [("CORE-1", ["lldp run"])]
    client.put("/api/vlans/settings", headers=super_admin, json={"lldp_auto": False})
