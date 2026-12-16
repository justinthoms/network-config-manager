# Copyright (c) 2026 Justin Thomas. Licensed under the MIT License (see LICENSE).
# Network Config Manager™ and NCM™ are trademarks of Justin Thomas.

"""Port configuration copy / move / swap (2.7.1)."""
from pathlib import Path

import pytest

from app.core.config import settings
from app.services import portops, vlanops

CISCO = """hostname SW1
!
interface GigabitEthernet1/0/10
 description CUST-A uplink
 switchport trunk allowed vlan 10,20
 switchport mode trunk
 spanning-tree portfast trunk
!
interface GigabitEthernet1/0/11
 description spare
 switchport access vlan 99
 switchport mode access
 shutdown
!
interface GigabitEthernet1/0/12
 no switchport
 ip address 10.0.0.1 255.255.255.252
!
interface Port-channel1
 switchport mode trunk
!
"""
HUAWEI = """#
sysname S1
#
interface XGigabitEthernet0/0/10
 description CUST-A
 port link-type trunk
 port trunk allow-pass vlan 10 20
#
interface XGigabitEthernet0/0/11
 port link-type access
 port default vlan 50
#
"""
JUNOS = """set system host-name MX1
set interfaces ge-0/0/10 description CUST-A
set interfaces ge-0/0/10 unit 0 family ethernet-switching interface-mode trunk
set interfaces ge-0/0/10 unit 0 family ethernet-switching vlan members V10
set interfaces ge-0/0/11 disable
set interfaces ge-0/0/11 description old
"""
H3C = """#
interface GigabitEthernet1/0/10
 port link-type trunk
 port trunk permit vlan 10 20
#
interface GigabitEthernet1/0/11
#
"""
ARUBA = """interface 1/1/10
    description CUST-A
    no shutdown
    vlan trunk native 1
    vlan trunk allowed 10,20
    exit
interface 1/1/11
    vlan access 50
    exit
"""
PROCURVE = """hostname "PC1"
interface 10
   name "CUST-A"
   exit
interface 11
   disable
   exit
vlan 1
   untagged 11-24
   exit
vlan 10
   name "TEN"
   untagged 10
   tagged 24
   exit
vlan 20
   tagged 10
   exit
"""


@pytest.fixture
def mk(client, super_admin, db):
    from app.models.backup import Backup
    root = Path(settings.backup_root); root.mkdir(parents=True, exist_ok=True)
    made = []

    def _mk(vendor, text, host=None):
        r = client.post("/api/devices/", headers=super_admin, json={"hostname": host or f"P-{vendor}-{len(made)}", "management_ip": "192.0.2.1",
                        "vendor": vendor, "username": "u", "password": "device-pass"})
        assert r.status_code == 200, r.text
        did = r.json()["id"]; made.append(did)
        b = Backup(device_id=did, status="SUCCESS"); db.add(b); db.commit()
        f = root / f"port-{did}-{b.id}.conf"; f.write_text(text); b.file_path = str(f); db.commit()
        return did
    yield _mk
    from app.services import settings_store as store
    store.set(db, vlanops.K_WRITE, None)
    for did in made:
        client.delete(f"/api/devices/{did}", headers=super_admin)


def _flat(steps):
    return [c if isinstance(c, str) else "Y?" + c[1] for s in steps for c in s]


def test_cisco_move_copy_swap(db, mk):
    did = mk("cisco", CISCO)
    p = portops.plan(db, did, "move", "GigabitEthernet1/0/10", "Gi1/0/11", "clear")
    assert p["ok"] and p["target"] == "GigabitEthernet1/0/11"
    c = _flat(p["_steps"])
    assert c[0] == "default interface GigabitEthernet1/0/11"
    assert c[1:6] == ["interface GigabitEthernet1/0/11", "description CUST-A uplink", "switchport trunk allowed vlan 10,20",
                      "switchport mode trunk", "spanning-tree portfast trunk"]
    assert c[6] == "no shutdown"                                  # source was up
    assert "default interface GigabitEthernet1/0/10" in c        # source cleared
    assert any("replaced" in x["msg"] for x in p["checks"])      # target had config
    rb = _flat(p["_rollback"])
    assert rb[0] == "default interface GigabitEthernet1/0/10" and "switchport access vlan 99" in rb and "shutdown" in rb
    # swap: both directions, admin state follows the config
    s = portops.plan(db, did, "swap", "Gi1/0/10", "Gi1/0/11")
    c = _flat(s["_steps"])
    assert c[:2] == ["default interface GigabitEthernet1/0/10", "default interface GigabitEthernet1/0/11"]
    i10 = c.index("interface GigabitEthernet1/0/10")
    assert c[i10 + 1:i10 + 4] == ["description spare", "switchport access vlan 99", "switchport mode access"] and c[i10 + 4] == "shutdown"
    # copy keeps the source; an IP address cannot be copied
    cp = portops.plan(db, did, "copy", "Gi1/0/10", "Gi1/0/11", "keep")
    assert "default interface GigabitEthernet1/0/10" not in _flat(cp["_steps"])
    bad = portops.plan(db, did, "copy", "Gi1/0/12", "Gi1/0/11")
    assert not bad["ok"] and any("IP address" in x["msg"] for x in bad["checks"])
    assert portops.plan(db, did, "move", "Gi1/0/12", "Gi1/0/11")["ok"]
    lag = portops.plan(db, did, "copy", "Port-channel1", "Gi1/0/11")
    assert not lag["ok"]
    with pytest.raises(portops.PortError):
        portops.plan(db, did, "copy", "Gi1/0/10", "GigabitEthernet1/0/10")


def test_huawei_h3c_junos_aruba_procurve(db, mk):
    p = portops.plan(db, mk("huawei", HUAWEI), "move", "XGigabitEthernet0/0/10", "XGE0/0/11", "clear_shutdown")
    c = _flat(p["_steps"])
    assert c[0] == "Y?clear configuration interface XGigabitEthernet0/0/11"
    assert c[1:6] == ["interface XGigabitEthernet0/0/11", "description CUST-A", "port link-type trunk",
                      "port trunk allow-pass vlan 10 20", "undo shutdown"]
    assert "Y?clear configuration interface XGigabitEthernet0/0/10" in c and c[-2:] == ["shutdown", "quit"]

    c = _flat(portops.plan(db, mk("h3c", H3C), "copy", "GigabitEthernet1/0/10", "GigabitEthernet1/0/11")["_steps"])
    assert c[:3] == ["interface GigabitEthernet1/0/11", "Y?default", "quit"] and "port trunk permit vlan 10 20" in c

    j = portops.plan(db, mk("juniper", JUNOS), "swap", "ge-0/0/10", "ge-0/0/11")
    c = _flat(j["_steps"])
    assert c[:2] == ["delete interfaces ge-0/0/10", "delete interfaces ge-0/0/11"]
    assert "set interfaces ge-0/0/10 description old" in c and "set interfaces ge-0/0/10 disable" in c
    assert "set interfaces ge-0/0/11 unit 0 family ethernet-switching vlan members V10" in c
    assert "set interfaces ge-0/0/11 disable" not in c

    a = portops.plan(db, mk("aruba_cx", ARUBA), "move", "1/1/10", "1/1/11", "clear")
    c = _flat(a["_steps"])
    assert c[:3] == ["interface 1/1/11", "no vlan access 50", "exit"]           # old target lines removed
    assert "vlan trunk allowed 10,20" in c and "no vlan trunk allowed 10,20" in c  # set on target, removed from source

    pc = portops.plan(db, mk("hp_procurve", PROCURVE), "swap", "10", "11")
    c = _flat(pc["_steps"])
    assert "no vlan 20 tagged 10" in c and "vlan 1 untagged 10" in c      # clear 10
    assert "vlan 1 untagged 10" in c and "vlan 10 untagged 11" in c and "vlan 20 tagged 11" in c
    assert pc["ok"]


def test_unsupported_vendor(db, mk):
    with pytest.raises(portops.PortError):
        portops.plan(db, mk("mikrotik", "/interface ethernet\n"), "copy", "ether1", "ether2")


def test_api_push_verify_rollback(client, super_admin, make_user, mk, monkeypatch, db):
    from app.models.backup import Backup
    did = mk("cisco", CISCO, host="PORT-SW1")
    moved = CISCO.replace(""" description spare
 switchport access vlan 99
 switchport mode access
 shutdown
""", """ description CUST-A uplink
 switchport trunk allowed vlan 10,20
 switchport mode trunk
 spanning-tree portfast trunk
""").replace("""interface GigabitEthernet1/0/10
 description CUST-A uplink
 switchport trunk allowed vlan 10,20
 switchport mode trunk
 spanning-tree portfast trunk
""", "interface GigabitEthernet1/0/10\n")
    state = {"text": CISCO}
    sent = []

    def fake_backup(device, s):
        b = Backup(device_id=device.id, status="SUCCESS"); s.add(b); s.commit()
        f = Path(settings.backup_root) / f"port-{device.id}-{b.id}.conf"; f.write_text(state["text"]); b.file_path = str(f); s.commit()
        return {"success": True, "backup_id": b.id}

    def fake_push(device, steps):
        sent.append(_flat(steps)); state["text"] = moved if len(sent) == 1 else CISCO
        return "ok", None
    monkeypatch.setattr("app.services.backup.run_backup", fake_backup)
    monkeypatch.setattr(portops, "_push", fake_push)

    _, adm = make_user("admin")
    assert client.get(f"/api/ports/device/{did}", headers=adm).status_code == 403
    pv = client.get(f"/api/ports/device/{did}", headers=super_admin).json()
    assert pv["supported"] and {p["name"] for p in pv["ports"]} >= {"GigabitEthernet1/0/10", "GigabitEthernet1/0/11"}
    assert not any(p["name"].startswith("Port-channel") for p in pv["ports"])
    j = client.post("/api/ports/plan", headers=super_admin, json={"device_id": did, "op": "move", "source": "Gi1/0/10",
                                                                  "target": "Gi1/0/11", "source_after": "clear"}).json()
    assert "_steps" not in j["preview"] and j["preview"]["ports"][1]["after"][0] == "description CUST-A uplink"
    # changes must be turned on, and the port name typed
    assert client.post(f"/api/ports/jobs/{j['id']}/push", headers=super_admin, json={"confirm": "GigabitEthernet1/0/11"}).status_code == 403
    client.put("/api/vlans/settings", headers=super_admin, json={"write_enabled": True})
    assert client.post(f"/api/ports/jobs/{j['id']}/push", headers=super_admin, json={"confirm": "wrong"}).status_code == 400
    r = client.post(f"/api/ports/jobs/{j['id']}/push", headers=super_admin, json={"confirm": "GigabitEthernet1/0/11"})
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "done", r.json()["results"]
    r = client.post(f"/api/ports/jobs/{j['id']}/rollback", headers=super_admin, json={"confirm": "GigabitEthernet1/0/11"})
    assert r.json()["status"] == "rolled_back" and len(sent) == 2
    assert client.get(f"/api/ports/jobs?device_id={did}", headers=super_admin).json()[0]["id"] == j["id"]


def test_push_stops_when_ports_changed_since_preview(client, super_admin, mk, monkeypatch, db):
    from app.models.backup import Backup
    did = mk("cisco", CISCO, host="PORT-SW2")

    def fake_backup(device, s):
        b = Backup(device_id=device.id, status="SUCCESS"); s.add(b); s.commit()
        f = Path(settings.backup_root) / f"port-{device.id}-{b.id}.conf"; f.write_text(CISCO.replace("vlan 99", "vlan 98")); b.file_path = str(f); s.commit()
        return {"success": True, "backup_id": b.id}
    monkeypatch.setattr("app.services.backup.run_backup", fake_backup)
    monkeypatch.setattr(portops, "_push", lambda d, s: pytest.fail("must not push"))
    client.put("/api/vlans/settings", headers=super_admin, json={"write_enabled": True})
    j = client.post("/api/ports/plan", headers=super_admin, json={"device_id": did, "op": "copy", "source": "Gi1/0/10", "target": "Gi1/0/11"}).json()
    r = client.post(f"/api/ports/jobs/{j['id']}/push", headers=super_admin, json={"confirm": "GigabitEthernet1/0/11"}).json()
    assert r["status"] == "failed" and "changed on the device" in r["results"]["push"]["error"]
