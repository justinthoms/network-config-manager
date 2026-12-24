# Copyright (c) 2026 Justin Thomas. Licensed under the MIT License (see LICENSE).
# Network Config Manager™ and NCM™ are trademarks of Justin Thomas.

"""Read-only API with API keys (2.9.0)."""
from pathlib import Path

import pytest

from app.core.config import settings
from app.services import apikeys

CFG = "hostname API-SW1\n!\nusername admin secret 5 $1$abcd$SuperSecretHash\nsnmp-server community S3cr3tComm RO\ninterface Gi1/0/1\n description uplink\n!\n"


@pytest.fixture
def dev(client, super_admin, db):
    from app.models.backup import Backup
    r = client.post("/api/devices/", headers=super_admin, json={"hostname": "API-SW1", "management_ip": "192.0.2.77", "vendor": "cisco",
                                                                "username": "u", "password": "device-pass", "site": "KOCHI", "model": "C9300"})
    did = r.json()["id"]
    root = Path(settings.backup_root); root.mkdir(parents=True, exist_ok=True)
    ids = []
    for i, txt in enumerate((CFG, CFG.replace("uplink", "uplink to core"))):
        b = Backup(device_id=did, status="SUCCESS"); db.add(b); db.commit()
        f = root / f"api-{did}-{b.id}.conf"; f.write_text(txt); b.file_path = str(f); db.commit(); ids.append(b.id)
    yield did, ids
    client.delete(f"/api/devices/{did}", headers=super_admin)


def _key(client, hdr, **kw):
    body = {"name": "zabbix-noc", "scopes": ["devices", "configs", "health", "inventory"], **kw}
    r = client.post("/api/api-keys", headers=hdr, json=body)
    assert r.status_code == 200, r.text
    return r.json()


def test_who_can_make_keys(client, super_admin, make_user):
    _, adm = make_user("admin")
    _, op = make_user("operator")
    assert client.post("/api/api-keys", headers=op, json={"name": "x1", "scopes": ["devices"]}).status_code == 403
    k = _key(client, adm, scopes=["devices"])
    assert k["key"].startswith("ncm_") and k["prefix"] == k["key"][:12] and not k["secrets"]
    # an Admin cannot make a key that reads secrets; a Super Admin can
    assert client.post("/api/api-keys", headers=adm, json={"name": "x2", "scopes": ["configs"], "secrets": True}).status_code == 403
    assert _key(client, super_admin, scopes=["configs"], secrets=True)["secrets"]
    # the key itself is never listed again
    lst = client.get("/api/api-keys", headers=adm).json()
    assert all("key" not in x for x in lst["keys"]) and k["key"] not in str(lst)
    assert client.post("/api/api-keys", headers=adm, json={"name": "x3", "scopes": ["write"]}).status_code == 400
    assert client.post("/api/api-keys", headers=adm, json={"name": "x4", "scopes": ["devices"], "allowed_ips": "10.0.0.0/33"}).status_code == 400


def test_read_only_api(client, super_admin, dev):
    did, (b1, b2) = dev
    k = _key(client, super_admin)
    h = {"Authorization": f"Bearer {k['key']}"}
    assert client.get("/api/v1", headers=h).json()["read_only"] is True
    r = client.get("/api/v1/devices", params={"q": "api-sw"}, headers=h).json()
    assert r["count"] == 1 and r["devices"][0]["hostname"] == "API-SW1" and "password" not in str(r)
    assert client.get("/api/v1/devices/api-sw1", headers={"X-API-Key": k["key"]}).json()["id"] == did
    cfg = client.get("/api/v1/devices/API-SW1/config", headers=h)
    assert cfg.status_code == 200 and "uplink to core" in cfg.text
    assert "S3cr3tComm" not in cfg.text and "SuperSecretHash" not in cfg.text and cfg.headers["X-NCM-Masked"] == "1"
    j = client.get(f"/api/v1/backups/{b1}/config", params={"format": "json"}, headers=h).json()
    assert j["masked"] and j["backup_id"] == b1 and "description uplink" in j["config"]
    assert [x["id"] for x in client.get(f"/api/v1/devices/{did}/backups", headers=h).json()["backups"]] == [b2, b1]
    ch = client.get(f"/api/v1/devices/{did}/changes", headers=h).json()["changes"]
    assert ch[0]["changed"] is True
    d = client.get("/api/v1/diff", params={"a": b1, "b": b2}, headers=h).json()
    assert any("uplink to core" in l for l in d["diff"]) and d["masked"]
    s = client.get("/api/v1/search", params={"q": "snmp-server community"}, headers=h).json()
    assert s["devices_matched"] >= 1 and "S3cr3tComm" not in str(s)
    assert client.get("/api/v1/health", headers=h).status_code == 200
    assert client.get("/api/v1/devices/API-SW1/health", headers=h).json()["health"] is None
    assert client.get("/api/v1/inventory", headers=h).status_code == 200
    assert client.get("/api/v1/find", params={"q": "10.1.2.3"}, headers=h).status_code == 200
    # nothing can be written
    for m in ("post", "put", "patch", "delete"):
        assert getattr(client, m)("/api/v1/devices", headers=h).status_code == 405
    # an API key is not a sign-in: the normal API refuses it
    assert client.get("/api/devices/", headers=h).status_code == 401
    assert client.delete(f"/api/devices/{did}", headers=h).status_code == 401


def test_secrets_scopes_ips_revoke_expiry(client, super_admin, make_user, dev, db):
    did, _ = dev
    sec = _key(client, super_admin, scopes=["configs"], secrets=True)
    t = client.get(f"/api/v1/devices/{did}/config", headers={"X-API-Key": sec["key"]})
    assert "S3cr3tComm" in t.text and t.headers["X-NCM-Masked"] == "0"
    assert client.get("/api/v1/devices", headers={"X-API-Key": sec["key"]}).status_code == 403      # no devices scope
    from app.models.audit import AuditLog
    assert db.query(AuditLog).filter(AuditLog.action == "API_CONFIG_READ", AuditLog.details.like("%with secrets%")).count() >= 1
    # IP allow-list (the test client is 'testclient')
    ipk = _key(client, super_admin, scopes=["devices"], allowed_ips="10.0.0.0/8")
    assert client.get("/api/v1/devices", headers={"X-API-Key": ipk["key"]}).status_code == 403
    # revoke: an Admin cannot revoke a secrets key; the Super Admin can
    _, adm = make_user("admin")
    assert client.delete(f"/api/api-keys/{sec['id']}", headers=adm).status_code == 403
    assert client.delete(f"/api/api-keys/{sec['id']}", headers=super_admin).json()["state"] == "revoked"
    assert client.get(f"/api/v1/devices/{did}/config", headers={"X-API-Key": sec["key"]}).status_code == 401
    # expiry
    from app.models.api_key import ApiKey
    from datetime import timedelta
    from app.core.timeutil import utcnow
    k = _key(client, super_admin, scopes=["devices"])
    row = db.get(ApiKey, k["id"]); row.expires_at = utcnow() - timedelta(minutes=1); db.commit()
    assert client.get("/api/v1/devices", headers={"X-API-Key": k["key"]}).status_code == 401
    assert client.get("/api/v1/devices", headers={"X-API-Key": "ncm_wrong"}).status_code == 401
    assert client.get("/api/v1/devices").status_code == 401


def test_rate_limit(client, super_admin, monkeypatch):
    monkeypatch.setattr(apikeys, "RATE_PER_MIN", 3)
    k = _key(client, super_admin, scopes=["devices"])
    h = {"X-API-Key": k["key"]}
    assert [client.get("/api/v1", headers=h).status_code for _ in range(4)] == [200, 200, 200, 429]
