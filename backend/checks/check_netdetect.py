# Copyright (c) 2026 Justin Thomas. Licensed under the MIT License (see LICENSE).
# Network Config Manager™ and NCM™ are trademarks of Justin Thomas.

"""Network type detection (2.6): STP / PVST / MSTP / MPLS, and how VLAN plans adapt to them."""
from pathlib import Path

import pytest

from app.core.config import settings
from app.services import netdetect, vlanops
from app.services import settings_store as store

MST = "\n spanning-tree mode mst\n".strip()


def test_detects_stp_modes_regions_and_mpls():
    f = netdetect.facts("cisco", "spanning-tree mode rapid-pvst\nspanning-tree vlan 1-100 priority 4096\n")
    assert f["stp"]["mode"] == "rapid-pvst" and netdetect.stp_root_priority(f, 50) == 4096
    ios = "spanning-tree mode mst\nspanning-tree mst configuration\n name R1\n revision 2\n instance 1 vlan 10-20\n"
    hw = "stp mode mstp\nstp region-configuration\n region-name R1\n revision-level 2\n instance 1 vlan 10 to 20\n active region-configuration\n"
    a, b = netdetect.facts("cisco", ios), netdetect.facts("huawei", hw)
    assert a["stp"]["region"]["digest"] == b["stp"]["region"]["digest"]            # same region across vendors
    assert netdetect.facts("cisco", ios.replace("revision 2", "revision 3"))["stp"]["region"]["digest"] != a["stp"]["region"]["digest"]
    assert netdetect.facts("cisco", "hostname x\n")["stp"] == {"mode": "pvst", "default": True, "region": None, "priority": {}}
    pe = netdetect.facts("huawei", "mpls lsr-id 1.1.1.1\nmpls\nmpls ldp\nvsi CCTV static\n")
    assert pe["mpls"]["role"] == "pe" and "vpls" in pe["mpls"]["l2vpn"]
    assert netdetect.facts("cisco_xr", "mpls ldp\n router-id 1.1.1.1\n")["mpls"]["role"] == "p"
    assert netdetect.facts("arista", "interface Vxlan1\n vxlan source-interface Loopback1\n")["vxlan"]


CORE = """hostname CORE
spanning-tree mode rapid-pvst
spanning-tree vlan 1-200 priority 4096
interface GigabitEthernet1/0/1
 switchport mode trunk
 switchport trunk allowed vlan 10
interface GigabitEthernet1/0/2
 no switchport
 ip address 10.0.0.1 255.255.255.252
mpls ldp router-id Loopback0
vrf definition CUST
"""
ACC = """hostname ACC
spanning-tree mode rapid-pvst
interface GigabitEthernet0/1
 switchport mode trunk
 switchport trunk allowed vlan 10
interface GigabitEthernet0/5
 switchport mode access
"""
PE2 = """hostname PE2
interface GigabitEthernet0/0
 no switchport
 ip address 10.0.0.2 255.255.255.252
interface GigabitEthernet0/1
 switchport mode trunk
 switchport trunk allowed vlan 10
mpls ldp router-id Loopback0
vrf definition CUST
"""
ACC2 = ACC.replace("hostname ACC", "hostname ACC2")


@pytest.fixture
def net(client, super_admin, db):
    from app.models.backup import Backup
    root = Path(settings.backup_root); root.mkdir(parents=True, exist_ok=True)
    ids = {}
    for host, text in (("CORE", CORE), ("ACC", ACC), ("PE2", PE2), ("ACC2", ACC2)):
        r = client.post("/api/devices/", headers=super_admin, json={"hostname": host, "management_ip": "192.0.2.2",
                        "vendor": "cisco", "username": "u", "password": "device-pass"})
        did = r.json()["id"]; ids[host] = did
        b = Backup(device_id=did, status="SUCCESS"); db.add(b); db.commit()
        f = root / f"nd-{did}-{b.id}.conf"; f.write_text(text); b.file_path = str(f); db.commit()
    L = lambda a, ap, b, bp: {"a": ids[a], "a_name": a, "a_port": ap, "b": ids[b], "b_name": b, "b_port": bp}
    store.set_json(db, vlanops.K_LINKS, {"at": "now", "links": [L("CORE", "Gi1/0/1", "ACC", "Gi0/1"),
                                                                L("CORE", "Gi1/0/2", "PE2", "Gi0/0"),
                                                                L("PE2", "Gi0/1", "ACC2", "Gi0/1")]})
    yield ids
    store.set(db, vlanops.K_LINKS, None)
    for did in ids.values():
        client.delete(f"/api/devices/{did}", headers=super_admin)


def test_pvst_root_is_checked_and_can_be_set(client, super_admin, net):
    plan = {"vlan": 500, "devices": [{"id": net["ACC"], "tagged": ["GigabitEthernet0/1"]}]}
    d = client.post("/api/vlans/preview", headers=super_admin, json=plan).json()
    assert any("no device here is set as its root" in c["msg"] for c in d["checks"])
    # with the core in the plan: the core already has priority 4096 for 1-200 but not for 500 -> suggested
    plan["devices"].append({"id": net["CORE"], "tagged": ["GigabitEthernet1/0/1"]})
    d = client.post("/api/vlans/preview", headers=super_admin, json=plan).json()
    assert d["stp"]["suggested_root_name"] == "CORE"
    d = client.post("/api/vlans/preview", headers=super_admin, json={**plan, "stp_root": net["CORE"]}).json()
    core = next(x for x in d["devices"] if x["hostname"] == "CORE")
    assert "spanning-tree vlan 500 priority 4096" in core["commands"] and "no spanning-tree vlan 500 priority" in core["rollback"]
    assert not any("no device here is set as its root" in c["msg"] for c in d["checks"])
    d = client.post("/api/vlans/preview", headers=super_admin, json={"vlan": 100, "devices": plan["devices"]}).json()
    assert any("already set on CORE" in c["msg"] for c in d["checks"])


def test_mpls_link_is_routed_and_path_reports_the_gap(client, super_admin, net):
    m = client.get("/api/vlans/map/10", headers=super_admin).json()
    kinds = {(l["a_name"], l["b_name"]): l["kind"] for l in m["links"]}
    assert kinds[("CORE", "PE2")] == "l3" and kinds[("CORE", "ACC")] == "l2"
    p = client.post("/api/vlans/path", headers=super_admin, json={"endpoints": [net["ACC"], net["ACC2"]]}).json()
    assert p["mpls_gaps"] and {p["mpls_gaps"][0]["from_name"], p["mpls_gaps"][0]["to_name"]} == {"CORE", "PE2"}
    assert len(p["links"]) == 2                     # the L2 links on both sides, never the MPLS link
    d = client.post("/api/vlans/preview", headers=super_admin, json={"vlan": 10, "devices": [{"id": net["CORE"], "tagged": ["GigabitEthernet1/0/2"]}]}).json()
    assert any("needs an L2VPN service" in c["msg"] for c in d["checks"])
    o = client.get("/api/vlans/network", headers=super_admin).json()
    assert "CORE" in o["mpls"]["pe"] and "ACC" in o["stp"]["rapid-pvst"]


def test_router_without_switchports_has_no_stp(client, super_admin, net):
    from app.services.netdetect import facts
    assert facts("cisco", "hostname R\n")["stp"]["mode"] == "pvst"      # vendor default, before ports are known
    from app.services.vlanops import device_state
    from app.core.database import SessionLocal
    from app.models.device import Device
    s = SessionLocal()
    try:
        d = s.get(Device, net["CORE"])
        assert device_state(s, d)["net"]["stp"]["mode"] == "rapid-pvst"   # configured mode is kept
        from app.models.backup import Backup
        from app.core.config import settings
        r = Device(hostname="R-ONLY", management_ip="192.0.2.3", vendor="cisco", username="u", password_encrypted="x")
        s.add(r); s.commit()
        b = Backup(device_id=r.id, status="SUCCESS"); s.add(b); s.commit()
        f = Path(settings.backup_root) / f"r-{r.id}.conf"; f.write_text("hostname R-ONLY\ninterface Gi0/0\n no switchport\n ip address 1.1.1.1 255.255.255.0\n")
        b.file_path = str(f); s.commit()
        assert device_state(s, r)["net"]["stp"]["mode"] is None              # a router runs no spanning tree
        s.delete(b); s.delete(r); s.commit()
    finally:
        s.close()


def test_mst_region_split_is_warned():
    from app.services.vlanops import _stp_checks
    seen, out = {}, []
    for i, (h, rev) in enumerate((("A", 1), ("B", 1), ("C", 2))):
        f = netdetect.facts("cisco", f"spanning-tree mode mst\nspanning-tree mst configuration\n name R\n revision {rev}\n")
        seen[i] = {"host": h, "vendor": "cisco", "mode": "mstp", "prio": None, "region": f["stp"]["region"], "best": None}
    _stp_checks(lambda lv, msg, dev=None: out.append((lv, msg)), 300, seen, None, {})
    assert any(lv == "warning" and "MST region 'R' is not the same" in m for lv, m in out)
