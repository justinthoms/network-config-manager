# Copyright (c) 2026 Justin Thomas. Licensed under the MIT License (see LICENSE).
# Network Config Manager™ and NCM™ are trademarks of Justin Thomas.

"""Inventory, MAC / IP tracking and NCM server health (2.8.0)."""
import json

import pytest

from app.models.health import HealthCheck
from app.services import nettables
from app.services.health import _role, _serial
from app.services.nettables import parse_arp_table, parse_mac_table


def test_serial_numbers():
    assert _serial("Processor board ID FOC1234X0AB") == "FOC1234X0AB"
    assert _serial("System Serial Number : FCW2233L0ZZ") == "FCW2233L0ZZ"
    assert _serial("ESN of slot 0: 2102351931P0K8000123") == "2102351931P0K8000123"
    assert _serial("Chassis                                JN11F4A9AAFC      MX204") == "JN11F4A9AAFC"
    assert _serial("Serial-Number: FG200FT921901234") == "FG200FT921901234"
    assert "serial" in _role("display esn") and "env" not in _role("show chassis hardware")


@pytest.mark.parametrize("vendor,text,want", [
    ("cisco", "  10    0011.2233.4455    DYNAMIC     Gi1/0/5\n All    0100.0ccc.cccc    STATIC      CPU", [("001122334455", "10", "Gi1/0/5")]),
    ("cisco_nxos", "* 10     0011.2233.4455   dynamic  0         F      F    Eth1/5", [("001122334455", "10", "Eth1/5")]),
    ("arista", "  10    0011.2233.4455    DYNAMIC     Et5        1       0:01:02 ago", [("001122334455", "10", "Et5")]),
    ("huawei", "0011-2233-4455 10/-/-        GE0/0/1             dynamic", [("001122334455", "10", "GE0/0/1")]),
    ("juniper", "   V10       00:11:22:33:44:55   D        -   ge-0/0/5.0         0         0", [("001122334455", "V10", "ge-0/0/5")]),
    ("aruba_cx", "00:11:22:33:44:55    10      dynamic    1/1/5", [("001122334455", "10", "1/1/5")]),
    ("hp_procurve", "  001122-334455 24    1", [("001122334455", "1", "24")]),
    ("mikrotik", " 0  D  mac-address=00:11:22:33:44:55 vid=10 on-interface=ether5 bridge=bridge1", [("001122334455", "10", "ether5")]),
])
def test_mac_tables(vendor, text, want):
    assert [(e["mac"], e["vlan"], e["port"]) for e in parse_mac_table(vendor, text)] == want


def test_arp_tables():
    assert parse_arp_table("cisco", "Internet  10.0.0.5   12   0011.2233.4455  ARPA   Vlan10") == \
        [{"mac": "001122334455", "ip": "10.0.0.5", "port": "Vlan10", "vlan": "10"}]
    assert parse_arp_table("juniper", "00:11:22:33:44:55 10.0.0.5        irb.10   none")[0]["vlan"] == "10"
    assert parse_arp_table("mikrotik", " 0 DC address=10.0.0.5 mac-address=00:11:22:33:44:55 interface=vlan10")[0]["port"] == "vlan10"


@pytest.fixture
def three(client, super_admin):
    ids = {}
    for h in ("INV-CORE", "INV-DIST", "INV-ACC"):
        r = client.post("/api/devices/", headers=super_admin, json={"hostname": h, "management_ip": "192.0.2.9", "vendor": "cisco",
                                                                    "username": "u", "password": "p", "model": "C9300"})
        ids[h] = r.json()["id"]
    yield ids
    for i in ids.values():
        client.delete(f"/api/devices/{i}", headers=super_admin)


def test_find_ranks_access_port_first(client, super_admin, make_user, three, db):
    many = [{"mac": f"0050560000{i:02x}", "vlan": "10", "port": "Gi1/0/1"} for i in range(30)]
    nettables.store_tables(db, three["INV-CORE"], many + [{"mac": "a4bb6dc01122", "vlan": "10", "port": "Gi1/0/1"}],
                           [{"mac": "a4bb6dc01122", "ip": "10.9.9.57", "port": "Vlan10", "vlan": "10"}])
    nettables.store_tables(db, three["INV-DIST"], [{"mac": "a4bb6dc01122", "vlan": "10", "port": "Po1"}], [])
    nettables.store_tables(db, three["INV-ACC"], [{"mac": "a4bb6dc01122", "vlan": "10", "port": "Gi1/0/17"}], [])
    _, viewer = make_user("viewer")
    for q in ("a4bb.6dc0.1122", "A4-BB-6D-C0-11-22", "10.9.9.57", "c01122"):
        r = client.get("/api/inventory/find", params={"q": q}, headers=viewer).json()
        assert r["results"], q
        x = r["results"][0]
        assert x["mac"] == "a4:bb:6d:c0:11:22" and x["best_is_edge"]
        assert (x["best"]["hostname"], x["best"]["port"]) == ("INV-ACC", "Gi1/0/17"), q
        assert {l["hostname"]: l["uplink"] for l in x["locations"]} == {"INV-ACC": False, "INV-DIST": True, "INV-CORE": True}
        assert x["ips"][0]["ip"] == "10.9.9.57"
    assert client.get("/api/inventory/find", params={"q": "zz"}, headers=viewer).json()["kind"] is None
    # a second read keeps the first-seen time of an entry that did not move
    first = client.get("/api/inventory/find", params={"q": "10.9.9.57"}, headers=viewer).json()["results"][0]["best"]["first_seen"]
    nettables.store_tables(db, three["INV-ACC"], [{"mac": "a4bb6dc01122", "vlan": "10", "port": "Gi1/0/17"}], None)
    assert client.get("/api/inventory/find", params={"q": "10.9.9.57"}, headers=viewer).json()["results"][0]["best"]["first_seen"] == first
    st = client.get("/api/inventory/tables", headers=viewer).json()
    assert st["macs"] >= 33 and st["enabled"]
    assert client.put("/api/inventory/tables/settings", headers=viewer, json={"enabled": False}).status_code == 403


def test_inventory_versions(client, super_admin, three, db):
    for name, ver, sn in (("INV-CORE", "17.9.4a", "FOC1"), ("INV-DIST", "17.9.4a", "FOC2"), ("INV-ACC", "17.6.5", None)):
        f = {"model": "C9300-48P", "version": ver}
        if sn:
            f["serial"] = sn
        db.add(HealthCheck(device_id=three[name], status="ok", summary=json.dumps({"facts": f})))
    db.commit()
    r = client.get("/api/inventory", headers=super_admin).json()
    rows = {x["hostname"]: x for x in r["devices"] if x["hostname"].startswith("INV-")}
    assert rows["INV-ACC"]["older"] and rows["INV-ACC"]["newest_for_model"] == "17.9.4a" and not rows["INV-CORE"]["older"]
    assert rows["INV-CORE"]["serial"] == "FOC1" and rows["INV-ACC"]["serial"] is None
    m = next(m for m in r["models"] if m["model"] == "C9300-48P")
    assert m["newest"] == "17.9.4a" and m["versions"][0] == {"version": "17.9.4a", "devices": 2}


def test_server_health(client, super_admin, make_user):
    r = client.get("/api/inventory/server", headers=super_admin).json()
    assert r["memory"]["total"] and r["disks"] and r["disks"][0]["path"] and 0 <= r["disks"][0]["percent"] <= 100
    assert r["status"] in ("ok", "warning", "critical")
    _, adm = make_user("admin")
    assert client.get("/api/inventory/server", headers=adm).json()["disks"][0]["path"] is None   # paths: Super Admin only
    _, op = make_user("operator")
    assert client.get("/api/inventory/server", headers=op).status_code == 403


def test_health_check_reads_tables_in_same_session(client, super_admin, three, db, monkeypatch):
    from app.models.device import Device
    from app.models.net_entry import NetEntry
    from app.services import health
    calls = []

    def fake(device, commands, max_chars=60000, max_chars_for=None):
        calls.append(list(commands))
        out = {"show mac address-table": "  20    0011.2233.4455    DYNAMIC     Gi1/0/9",
               "show ip arp": "Internet  10.7.7.7   1   0011.2233.4455  ARPA   Vlan20",
               "show version": "Cisco IOS XE Software, Version 17.9.4a\nProcessor board ID FOC9999"}
        return {"prompt": "sw#", "results": [{"command": c, "output": out.get(c, "ok"), "ok": True, "error": None} for c in commands]}
    monkeypatch.setattr("app.services.network.run_show_commands", fake)
    row = health.run_check(db, db.get(Device, three["INV-ACC"]))
    assert len(calls) == 1 and "show mac address-table" in calls[0] and "show ip arp" in calls[0]
    assert not any(o["command"] == "show mac address-table" for o in json.loads(row.outputs))
    assert json.loads(row.summary)["facts"]["serial"] == "FOC9999"
    e = db.query(NetEntry).filter(NetEntry.device_id == three["INV-ACC"]).all()
    assert {(x.kind, x.port) for x in e} == {("mac", "Gi1/0/9"), ("arp", "Vlan20")}


def test_lldp_links_mark_uplinks_and_warn_before_a_port_change(client, super_admin, three, db):
    from app.services import portops, settings_store as store, vlanops
    core, acc = three["INV-CORE"], three["INV-ACC"]
    # one MAC on each port: only LLDP tells the trunk from the access port. INV-ACC < INV-CORE by name, so use the core as the edge
    store.set_json(db, vlanops.K_LINKS, {"at": None, "links": [{"a": acc, "a_name": "INV-ACC", "a_port": "Gi1/0/48",
                                                               "b": core, "b_name": "INV-CORE", "b_port": "Gi1/0/2"}]})
    try:
        nettables.store_tables(db, acc, [{"mac": "a4bb6dc0beef", "vlan": "10", "port": "GigabitEthernet1/0/48"}], [])
        nettables.store_tables(db, core, [{"mac": "a4bb6dc0beef", "vlan": "10", "port": "GigabitEthernet1/0/7"}], [])
        x = client.get("/api/inventory/find", params={"q": "a4bb6dc0beef"}, headers=super_admin).json()["results"][0]
        assert (x["best"]["hostname"], x["best"]["port"]) == ("INV-CORE", "GigabitEthernet1/0/7")
        up = next(l for l in x["locations"] if l["hostname"] == "INV-ACC")
        assert up["uplink"] and up["why"] == "LLDP neighbour INV-CORE"

        from pathlib import Path
        from app.core.config import settings
        from app.models.backup import Backup
        root = Path(settings.backup_root)
        root.mkdir(parents=True, exist_ok=True)
        f = root / "inv-core-lldp.conf"
        f.write_text("interface GigabitEthernet1/0/1\n description A\n!\ninterface GigabitEthernet1/0/2\n description trunk\n!\n")
        db.add(Backup(device_id=core, status="SUCCESS", file_path=str(f)))
        db.commit()
        ports = {p["name"]: p["neighbor"] for p in client.get(f"/api/ports/device/{core}", headers=super_admin).json()["ports"]}
        assert ports["GigabitEthernet1/0/2"] == "INV-ACC Gi1/0/48" and ports["GigabitEthernet1/0/1"] is None
        p = portops.plan(db, core, "copy", "Gi1/0/1", "Gi1/0/2")
        assert any("connected to INV-ACC" in c["msg"] for c in p["checks"])
    finally:
        store.set(db, vlanops.K_LINKS, None)
