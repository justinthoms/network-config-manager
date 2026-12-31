# Copyright (c) 2026 Justin Thomas. Licensed under the MIT License (see LICENSE).
# Network Config Manager™ and NCM™ are trademarks of Justin Thomas.

"""Who last edited a device, unsaved configuration, vulnerabilities and end of support (2.10)."""
import json
import time
from datetime import timedelta

import httpx
import pytest

from app.core.timeutil import utcnow
from app.models.backup import Backup
from app.models.health import HealthCheck
from app.services import configstate, vulns
from checks.fake_ios import FakeIOS

G1 = "GigabitEthernet1/0/1"


@pytest.mark.parametrize("vendor,text,by,at", [
    ("cisco", "!\n! Last configuration change at 10:11:12 IST Fri Dec 25 2026 by justin\n! NVRAM config last updated at 09:00:00 IST Fri Dec 25 2026 by old\n", "justin", "10:11:12 IST Fri Dec 25 2026"),
    ("cisco", "! Last configuration change at 10:11:12 UTC Fri Dec 25 2026\nversion 15.2\n", None, "10:11:12 UTC Fri Dec 25 2026"),
    ("cisco_xr", "!! IOS XR Configuration 7.9.2\n!! Last configuration change at Fri Dec 25 10:11:12 2026 by noc\n", "noc", "Fri Dec 25 10:11:12 2026"),
    ("huawei", "!Software Version V200R021C10SPC600\n!Last configuration was updated at 2026-12-25 10:11:12+05:30 by admin1\n!Last configuration was saved at 2026-12-20 by x\n", "admin1", "2026-12-25 10:11:12+05:30"),
])
def test_last_edit(vendor, text, by, at):
    assert configstate.last_edit(vendor, text) == {"at": at, "by": by}


class Conn:
    def __init__(self, out):
        self.out = out

    def send_command(self, cmd, **kw):
        if isinstance(self.out, Exception):
            raise self.out
        return self.out


def test_devices_that_answer_themselves():
    r = lambda v, o, run="": configstate.read(Conn(o), v, run)  # noqa: E731
    assert r("huawei", "Warning:The current configuration is NOT the same as the saved configuration!")["unsaved"] is True
    assert r("huawei", "Info:The current configuration is the SAME as the saved configuration!")["unsaved"] is False
    assert "unsaved" not in r("huawei", "Error: Unrecognized command found at '^' position.")
    assert r("hp_procurve", "Running configuration has been changed and needs to be saved.")["unsaved"] is True
    assert r("hp_procurve", "Running configuration is same as the startup configuration.")["unsaved"] is False
    assert r("juniper", "0   2026-12-25 10:11:12 IST by justin via cli\n1   2026-12-20 09:00:00 IST by old via cli") == \
        {"unsaved": False, "at": "2026-12-25 10:11:12 IST", "by": "justin"}
    # refused, or a broken session: unknown, never "saved" and never an error
    assert "unsaved" not in r("cisco", "% Invalid input detected at '^' marker.")
    assert configstate.read(Conn(OSError("gone")), "cisco", "hostname A") == {}
    assert r("cisco", "startup-config is not present")["never_saved"]


def test_compare_ignores_noise_and_certificates():
    saved = ("Using 9 out of 99 bytes\n!\nversion 17.9\nhostname A\ncrypto pki certificate chain TP\n certificate self-signed 01 nvram:x.cer\n"
             "interface Gi1/0/1\n description a\n!\nend\n")
    run = ("Building configuration...\n\nCurrent configuration : 9 bytes\n! Last configuration change at x\nversion 17.9\nhostname A\n"
           "crypto pki certificate chain TP\n certificate self-signed 01\n  30820330 30820218\n  \tquit\ninterface Gi1/0/1\n description a\n!\nend\n\nA#")
    assert configstate.compare(saved, run) == (0, [])
    n, d = configstate.compare(saved, run.replace(" description a", " description b\n shutdown"))
    assert n == 3 and d == ["  interface Gi1/0/1", "- " + " description a", "+ " + " description b", "+ " + " shutdown"]


@pytest.fixture
def sw(client, super_admin):
    s = FakeIOS({G1: ["description a"]})
    did = client.post("/api/devices/", headers=super_admin, json={"hostname": "STATE-SW", "management_ip": "127.0.0.1", "vendor": "cisco",
                                                                 "username": "u", "password": "device-pass", "ssh_port": s.port, "model": "OLD-3750"}).json()["id"]
    yield s, did
    client.delete(f"/api/devices/{did}", headers=super_admin)
    s.close()


def test_backup_over_ssh_records_editor_and_unsaved_lines(client, super_admin, make_user, sw, db):
    s, did = sw
    run = lambda: client.post(f"/api/backups/{did}/run", headers=super_admin).json()  # noqa: E731
    row = lambda h=super_admin: next(r for r in client.get("/api/inventory/config-state", headers=h).json()["devices"] if r["device_id"] == did)  # noqa: E731
    assert run()["success"]
    assert row()["by"] == "justin" and row()["unsaved"] is False
    s.editor = "rahul"
    s.ports[G1] += ["shutdown", "snmp-server community VerySecret77 RO"]
    assert run()["success"]
    r = row(make_user("viewer")[1])
    assert r["by"] == "rahul" and r["unsaved"] is True and r["lines"] == 2 and "+ " + " shutdown" in r["diff"]
    # the lines are stored without secrets
    assert "VerySecret77" not in db.query(Backup).filter(Backup.id == r["backup_id"]).one().state
    tl = client.get(f"/api/backups/changes?device_id={did}", headers=super_admin).json()
    assert tl[0]["by"] == "rahul" and tl[0]["unsaved"] is True and "diff" not in tl[0]
    # turned off: only the backup itself is read
    assert client.put("/api/inventory/config-state/settings", headers=make_user("operator")[1], json={"enabled": False}).status_code == 403
    client.put("/api/inventory/config-state/settings", headers=super_admin, json={"enabled": False})
    n = len(s.commands)
    assert run()["success"] and not [c for c in s.commands[n:] if "start" in c]
    client.put("/api/inventory/config-state/settings", headers=super_admin, json={"enabled": True})


# ── vulnerabilities ──

@pytest.mark.parametrize("vendor,version,want", [
    ("cisco", "17.9.4a", "cisco:ios_xe:17.9.4a:*"), ("cisco", "16.09.04", "cisco:ios_xe:16.9.4:*"),
    ("cisco", "15.2(7)E3", r"cisco:ios:15.2\(7\)e3:*"), ("cisco_nxos", "9.3(5)", r"cisco:nx-os:9.3\(5\):*"),
    ("cisco_asa", "9.16(4)14", "cisco:adaptive_security_appliance_software:9.16.4.14:*"),
    ("juniper", "22.4R3-S2.11", "juniper:junos:22.4:r3-s2"), ("arista", "4.31.2F", "arista:eos:4.31.2f:*"),
    ("fortinet", "v7.2.8 build1639", "fortinet:fortios:7.2.8:*"), ("paloalto", "10.1.9-h1", "paloaltonetworks:pan-os:10.1.9:h1"),
    ("mikrotik", "7.12.1 (stable)", "mikrotik:routeros:7.12.1:*"), ("aruba_cx", "FL.10.10.1000", "arubanetworks:arubaos-cx:10.10.1000:*"),
    ("huawei", "V200R021C10SPC600", None), ("cisco", None, None),
])
def test_versions_to_nvd_names(vendor, version, want):
    p = vulns.product(vendor, version)
    assert (vulns.cpe(p).startswith("cpe:2.3:o:" + want + ":*:*") if want and not want.endswith(":*") else
            vulns.cpe(p) == f"cpe:2.3:o:{want}:*:*:*:*:*:*" if want else p is None), p and vulns.cpe(p)


def test_release_train():
    rel = [{"name": n} for n in ("7", "7.2", "17.9", "17.1")]
    assert vulns.train(rel, "7.2.8")["name"] == "7.2" and vulns.train(rel, "17.12.1") is None


def _cve(i, score, sev, kev=False):
    c = {"id": i, "published": "2026-01-02T00:00:00", "descriptions": [{"lang": "es", "value": "x"}, {"lang": "en", "value": f"About {i}"}],
         "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": score, "baseSeverity": sev}}]}}
    return {"cve": {**c, **({"cisaExploitAdd": "2026-01-05"} if kev else {})}}


def test_check_online(client, super_admin, make_user, sw, db, monkeypatch):
    _, did = sw
    asked = []

    def answer(req):
        asked.append(req)
        u = str(req.url)
        if "endoflife" in u:
            day = (utcnow() - timedelta(days=30)).date().isoformat()
            return httpx.Response(200, json={"result": {"releases": [{"name": "17.9", "isEol": True, "eolFrom": day}]}})
        if "/cves/" in u:
            return httpx.Response(200, json={"totalResults": 2, "vulnerabilities": [_cve("CVE-2026-1", 9.8, "CRITICAL"), _cve("CVE-2026-2", 7.5, "HIGH", True)]})
        return httpx.Response(200, json={"totalResults": 0})
    real = httpx.Client
    monkeypatch.setattr(vulns.httpx, "Client", lambda **k: real(transport=httpx.MockTransport(answer), **k))
    monkeypatch.setattr(vulns, "PAUSE", 0)
    monkeypatch.setattr(vulns, "PAUSE_KEY", 0)
    db.add(HealthCheck(device_id=did, status="ok", summary=json.dumps({"facts": {"version": "17.9.4a", "model": "C9300-48P", "serial": "FOC-SECRET-1"}})))
    db.commit()

    # off by default: nothing leaves the server
    v = client.get("/api/inventory/vulns", headers=super_admin).json()
    assert v["enabled"] is False
    assert client.post("/api/inventory/vulns/refresh", headers=super_admin).status_code == 400
    vulns.refresh_if_due()
    assert not asked
    assert client.put("/api/inventory/vulns/settings", headers=make_user("operator")[1], json={"enabled": True}).status_code == 403
    v = client.put("/api/inventory/vulns/settings", headers=super_admin, json={"enabled": True, "api_key": "nvd-key-1234"}).json()
    assert v["has_key"] and "nvd-key-1234" not in json.dumps(v)
    assert client.post("/api/inventory/vulns/refresh", headers=super_admin).status_code == 200
    for _ in range(100):
        v = client.get("/api/inventory/vulns", headers=super_admin).json()
        if not v["run"].get("running"):
            break
        time.sleep(0.05)
    g = next(x for x in v["software"] if x["version"] == "17.9.4a")
    assert g["status"] == "checked" and g["exploited"] == 1 and g["counts"]["CRITICAL"] == 1 and g["support"]["state"] == "ended"
    d = client.get(f"/api/inventory/vulns/{g['key']}", headers=make_user("viewer")[1]).json()
    assert [c["id"] for c in d["cves"]] == ["CVE-2026-2", "CVE-2026-1"] and d["cves"][0]["text"] == "About CVE-2026-2"
    # only product and version go out, and the key only to NVD
    sent = " ".join(str(r.url) for r in asked)
    assert "ios_xe:17.9.4a" in sent and not any(x in sent for x in ("STATE-SW", "127.0.0.1", "FOC-SECRET-1", "C9300"))
    assert all(("apikey" in r.headers) == (r.url.host == "services.nvd.nist.gov") for r in asked)
    client.put("/api/inventory/vulns/settings", headers=super_admin, json={"enabled": False, "api_key": ""})


def test_unknown_version_is_not_called_safe():
    c = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(200, json={"totalResults": 0, "vulnerabilities": []})))
    assert vulns.fetch_cves(c, "cpe:2.3:o:cisco:ios_xe:99.1:*:*:*:*:*:*:*", None, pause=lambda: None)["known"] is False


def test_hardware_support_dates(client, super_admin, make_user, sw, db):
    day = (utcnow() + timedelta(days=60)).date().isoformat()
    body = {"vendor": "cisco", "model": "OLD-3750", "until": day, "note": "EOL123"}
    assert client.put("/api/inventory/vulns/models", headers=make_user("operator")[1], json=body).status_code == 403
    v = client.put("/api/inventory/vulns/models", headers=super_admin, json=body)
    assert v.status_code == 200, v.text
    h = next(x for x in v.json()["hardware"] if x["model"] == "OLD-3750")
    assert h["state"] == "soon" and h["note"] == "EOL123"
    client.put("/api/inventory/vulns/models", headers=super_admin, json={**body, "until": None})
