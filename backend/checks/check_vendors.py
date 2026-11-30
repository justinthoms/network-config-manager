# Copyright (c) 2026 Justin Thomas. Licensed under the MIT License (see LICENSE).
# Network Config Manager™ and NCM™ are trademarks of Justin Thomas.

"""Vendor registry (2.4): every vendor entry is complete and safe."""
import re

import pytest
from netmiko.ssh_dispatcher import CLASS_MAPPER

from app.services import vendors, command_policy, health
from app.services.network import validate_show_command, LiveCommandError, SUPPORTED

ORIGINAL = {"cisco", "huawei", "juniper", "arista"}
NEW = [k for k in vendors.VENDORS if k not in ORIGINAL]


class _NoDB:
    pass


@pytest.fixture(autouse=True)
def _no_extra_commands(monkeypatch):
    from app.services import settings_store
    monkeypatch.setattr(settings_store, "get_json", lambda db, key, default=None: None)


def test_registry_has_popular_vendors():
    for key in ("cisco_nxos", "cisco_xr", "cisco_asa", "mikrotik", "fortinet", "paloalto", "aruba_cx",
                "hp_procurve", "h3c", "nokia_sros", "dell_os10", "ubiquiti", "vyos", "zte", "extreme", "ruijie"):
        assert key in vendors.VENDORS
    assert set(SUPPORTED) == set(vendors.VENDORS)


@pytest.mark.parametrize("key", list(vendors.VENDORS))
def test_netmiko_driver_exists(key):
    v = vendors.VENDORS[key]
    assert v.netmiko in CLASS_MAPPER, f"{key}: no Netmiko driver {v.netmiko}"
    if v.telnet:
        assert f"{v.netmiko}_telnet" in CLASS_MAPPER, f"{key}: no Telnet driver"
    assert v.category in vendors.CATEGORIES
    assert re.match(r"^#[0-9a-fA-F]{6}$", v.color)
    assert 1 <= len(v.short) <= 3 and v.backup


@pytest.mark.parametrize("key", NEW)
def test_builtin_and_health_commands_are_read_only_and_allowed(key):
    v = vendors.VENDORS[key]
    assert v.builtin and v.health
    for cmd in v.builtin:
        validate_show_command(key, cmd)
        command_policy.check_sensitive(cmd)
    for cmd in health.DEFAULT_COMMANDS[key]:
        command_policy.check(_NoDB(), key, cmd)


@pytest.mark.parametrize("key", list(vendors.VENDORS))
def test_backup_command_is_never_a_live_command(key):
    # The backup command prints the configuration; it must not pass the live-command policy.
    for cmd in vendors.VENDORS[key].backup:
        with pytest.raises(LiveCommandError):
            command_policy.check(_NoDB(), key, cmd)


@pytest.mark.parametrize("vendor,cmd", [
    ("mikrotik", "/export"), ("mikrotik", "/system reboot"), ("mikrotik", "/user print"),
    ("mikrotik", "/log print follow"), ("mikrotik", "/interface print file=x"), ("mikrotik", "/ip address set 0"),
    ("fortinet", "execute reboot"), ("fortinet", "show"), ("fortinet", "config system admin"),
    ("paloalto", "request restart system"), ("paloalto", "configure"), ("cisco_asa", "write memory"),
    ("cisco_nxos", "reload"), ("nokia_sros", "admin reboot"), ("vyos", "set system host-name x"),
])
def test_dangerous_commands_refused(vendor, cmd):
    with pytest.raises(LiveCommandError):
        command_policy.check(_NoDB(), vendor, cmd)


def test_volatile_patterns_do_not_hide_real_config():
    from app.services.diff import normalise
    real = ["hostname core-1", "interface GigabitEthernet0/1", " description uplink", "vlan 10", "!",
            "set system host-name fw1", "/ip address add address=10.0.0.1/24 interface=ether1",
            "config system interface", "    edit \"port1\"", "router bgp 65001", "# comment by admin",
            "snmp-server community x ro", "set deviceconfig system hostname pa1", "#"]
    kept, _ = normalise(real, ignore_volatile=True)
    assert kept == [x.rstrip() for x in real]
    noise = ["# 2026-11-23 10:00:00 by RouterOS 7.15.3", "#config-version=FGT60F-7.2.5-FW-build1517:opmode=0",
             "#conf_file_ver=123456789", ": Saved", "Cryptochecksum:abcd1234", "!! Last configuration change at Mon",
             "Mon Nov 23 10:00:00.123 UTC", "# Generated MON NOV 23 10:00:00 2026 UTC", "Building configuration...",
             "Current configuration : 4321 bytes", "! Last configuration change at 10:00:00 UTC Mon Nov 23 2026"]
    kept, _ = normalise(noise, ignore_volatile=True)
    assert kept == []


def test_masking_key_value_and_fortios():
    from app.services.ai_review import mask_secrets
    out = mask_secrets('/ip ipsec peer add secret="s3cr3t"\n/user add name=ops password=Hunter22\n'
                       "set password ENC SH2abcdef\nset psksecret ENC xyz==\n"
                       "/snmp community set [ find default=yes ] name=public\n/ip address add comment=\"key server\"")
    for secret in ("s3cr3t", "Hunter22", "SH2abcdef", "xyz==", "=public"):
        assert secret not in out
    assert 'comment="key server"' in out and "community set" in out


class FakeConn:
    def __init__(self, replies):
        self.replies, self.sent = replies, []

    def send_command(self, cmd, **kw):
        self.sent.append(cmd)
        r = self.replies.get(cmd, "")
        if isinstance(r, Exception):
            raise r
        return r

    def send_command_timing(self, cmd, **kw):
        self.sent.append(cmd)
        return ""

    def check_enable_mode(self):
        return True

    def enable(self):
        pass


def test_generic_backup_uses_next_command_when_first_fails():
    from app.services.backup import _generic_config
    conn = FakeConn({"admin display-config": "Error: Unrecognized command found at '^' position.",
                     "admin show configuration": "admin show configuration\n" + "configure {\n    system {\n        name \"pe1\"\n    }\n}\n" * 3})
    out = _generic_config(conn, "nokia_sros")
    assert out.startswith("configure {") and conn.sent[-1] == "admin show configuration"
    with pytest.raises(RuntimeError):
        _generic_config(FakeConn({}), "fortinet")


def test_health_parsing_new_vendors():
    samples = {
        "mikrotik": [("/system resource print", "uptime: 1w2d\nversion: 7.15.3 (stable)\nfree-memory: 160MiB\n"
                      "total-memory: 256MiB\ncpu-load: 7%\nboard-name: RB4011iGS+\n"),
                     ("/interface print terse", " 0 R  name=ether1 type=ether\n 1    name=ether2 type=ether\n"
                      " 2 X  name=ether3 type=ether\n")],
        "fortinet": [("get system performance status", "CPU states: 2% user 1% system 0% nice 97% idle\n"
                      "Memory: 1983216k total, 851208k used (42.9%), 1132008k free\n")],
        "cisco_nxos": [("show system resources", "CPU states  :   2.50% user,   1.00% kernel,   96.50% idle\n"
                        "Memory usage:   16400000K total,   8200000K used,   8200000K free\n")],
    }
    a = health.analyse("mikrotik", [{"command": c, "output": o, "ok": True} for c, o in samples["mikrotik"]])
    assert a["cpu"] == 7 and a["memory"] == 38 and a["facts"]["model"] == "RB4011iGS+"
    assert a["interfaces"]["counts"] == {"up": 1, "down": 1, "admin_down": 1}
    a = health.analyse("fortinet", [{"command": c, "output": o, "ok": True} for c, o in samples["fortinet"]])
    assert a["cpu"] == 3 and a["memory"] == 43
    a = health.analyse("cisco_nxos", [{"command": c, "output": o, "ok": True} for c, o in samples["cisco_nxos"]])
    assert a["cpu"] == 4 and a["memory"] == 50


def test_api_vendor_list_and_telnet_rules(client, super_admin):
    r = client.get("/api/meta/vendors")
    assert r.status_code == 200 and len(r.json()["vendors"]) == len(vendors.VENDORS)
    ok = client.post("/api/devices/", headers=super_admin, json={
        "hostname": "x-mt-1", "management_ip": "192.0.2.60", "vendor": "mikrotik", "username": "a",
        "password": "device-pass"})
    assert ok.status_code == 200 and ok.json()["vendor"] == "mikrotik"
    bad = client.post("/api/devices/", headers=super_admin, json={
        "hostname": "x-fg-1", "management_ip": "192.0.2.61", "vendor": "fortinet", "protocol": "telnet",
        "username": "a", "password": "device-pass"})
    assert bad.status_code == 400 and "Telnet" in bad.json()["detail"]
    upd = client.patch(f"/api/devices/{ok.json()['id']}", headers=super_admin, json={"protocol": "telnet"})
    assert upd.status_code == 400
    client.delete(f"/api/devices/{ok.json()['id']}", headers=super_admin)
