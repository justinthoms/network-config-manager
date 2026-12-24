# Copyright (c) 2026 Justin Thomas. Licensed under the MIT License (see LICENSE).
# Network Config Manager™ and NCM™ are trademarks of Justin Thomas.

"""Two-step sign-in (2.9.0)."""
import base64
import time

import pytest

from app.models.user import User
from app.services import settings_store as store
from app.services import twofactor as tf

PW = "Test-User-Pass-77"


def _login(client, name, code=None, pw=PW):
    return client.post("/api/auth/login", json={"username": name, "password": pw, "code": code})


def _next(db, uid, secret):
    """A code that was not used yet."""
    db.expire_all()
    last = db.get(User, uid).totp_last_step or 0
    return tf.code_at(secret, max(int(time.time()) // tf.STEP, last + 1))


@pytest.fixture
def on(client, db, make_user):
    def _on(role="operator"):
        uid, h = make_user(role)
        s = client.post("/api/auth/2fa/setup", headers=h, json={"password": PW}).json()
        r = client.post("/api/auth/2fa/enable", headers=h, json={"code": tf.code_at(s["secret"], int(time.time()) // 30)})
        assert r.status_code == 200, r.text
        db.expire_all()
        return uid, db.get(User, uid).username, s, r.json(), {"Authorization": "Bearer " + r.json()["access_token"]}, h
    yield _on
    store.set(db, tf.K_REQUIRED, None)


def test_rfc6238_vectors():
    secret = base64.b32encode(b"12345678901234567890").decode()
    for t, want in ((59, "287082"), (1111111109, "081804"), (1234567890, "005924"), (20000000000, "353130")):
        assert tf.code_at(secret, t // 30) == want


def test_sign_in_needs_the_code_once(client, db, on):
    uid, name, s, out, new, old = on()
    assert s["qr"].startswith("data:image/svg+xml") and f"NCM:{name}" in s["uri"]
    assert s["secret"] not in (db.get(User, uid).totp_secret or "")                     # stored encrypted
    assert client.get("/api/auth/me", headers=old).status_code == 401                     # other sessions ended
    assert client.get("/api/auth/me", headers=new).json()["two_step"] is True
    r = _login(client, name)
    assert r.status_code == 401 and r.json()["detail"] == "code_required" and "access_token" not in r.text
    assert _login(client, name, "000000", pw="wrong").json()["detail"] == "Invalid username or password"
    code = _next(db, uid, s["secret"])
    assert _login(client, name, code).status_code == 200
    assert _login(client, name, code).status_code == 401                                 # used already


def test_recovery_codes(client, db, on):
    uid, name, s, out, h, _ = on()
    codes = out["recovery_codes"]
    assert len(set(codes)) == 10 and codes[0] not in db.get(User, uid).totp_recovery
    assert _login(client, name, codes[0].lower().replace("-", " ")).status_code == 200
    assert _login(client, name, codes[0]).status_code == 401
    r = client.post("/api/auth/2fa/recovery-codes", headers=h, json={"password": PW, "code": codes[1]})
    assert r.status_code == 200 and _login(client, name, codes[2]).status_code == 401
    assert _login(client, name, r.json()["recovery_codes"][0]).status_code == 200


def test_codes_cannot_be_guessed(client, on):
    _, name, *_ = on()
    for _ in range(5):
        assert _login(client, name, "000000").status_code == 401
        assert _login(client, name).status_code in (401, 429)                            # the password alone does not reset the count
    assert _login(client, name, "000000").status_code == 429


def test_setup_and_disable_need_the_password(client, db, on, make_user):
    _, h0 = make_user("viewer")
    assert client.post("/api/auth/2fa/setup", headers=h0, json={"password": "nope"}).status_code == 400
    assert client.post("/api/auth/2fa/enable", headers=h0, json={"code": "123456"}).status_code == 400
    client.post("/api/auth/2fa/setup", headers=h0, json={"password": PW})
    assert client.get("/api/auth/me", headers=h0).json()["two_step"] is False               # pending changes nothing
    uid, name, s, out, h, _ = on()
    assert client.post("/api/auth/2fa/setup", headers=h, json={"password": PW}).status_code == 400
    assert client.post("/api/auth/2fa/disable", headers=h, json={"password": "x", "code": out["recovery_codes"][0]}).status_code == 400
    assert client.post("/api/auth/2fa/disable", headers=h, json={"password": PW, "code": "000000"}).status_code == 400
    assert client.post("/api/auth/2fa/disable", headers=h, json={"password": PW, "code": _next(db, uid, s["secret"])}).status_code == 200
    assert _login(client, name).status_code == 200


def test_policy(client, db, on, super_admin, make_user):
    assert client.put("/api/security/two-step", headers=super_admin, json={"policy": "admins"}).status_code == 400   # self first
    _, _, _, _, boss, _ = on("super_admin")
    _, adm = make_user("admin")
    _, op = make_user("operator")
    assert client.put("/api/security/two-step", headers=adm, json={"policy": "all"}).status_code == 403
    assert client.put("/api/security/two-step", headers=boss, json={"policy": "admins"}).status_code == 200
    r = client.get("/api/devices/", headers=adm)
    assert r.status_code == 403 and r.json()["detail"] == "two_step_required"
    assert client.get("/api/auth/me", headers=adm).json()["two_step_required"] is True
    assert client.get("/api/devices/", headers=op).status_code == 200
    s = client.post("/api/auth/2fa/setup", headers=adm, json={"password": PW}).json()
    t = client.post("/api/auth/2fa/enable", headers=adm, json={"code": tf.code_at(s["secret"], int(time.time()) // 30)}).json()
    assert client.get("/api/devices/", headers={"Authorization": "Bearer " + t["access_token"]}).status_code == 200
    client.put("/api/security/two-step", headers=boss, json={"policy": "off"})
    assert client.get("/api/devices/", headers=op).status_code == 200


def test_reset_by_admin_and_on_the_server(client, db, on, make_user, super_admin):
    from app import reset_2fa
    uid, name, *_ = on()
    _, adm = make_user("admin")
    assert client.post(f"/api/users/{uid}/2fa/reset", headers=adm).status_code == 200
    assert _login(client, name).status_code == 200
    uid2, name2, *_ = on("admin")
    assert client.post(f"/api/users/{uid2}/2fa/reset", headers=adm).status_code == 403
    assert reset_2fa.main([name2]) == 0 and _login(client, name2).status_code == 200
    assert reset_2fa.main(["nobody"]) == 1
    users = client.get("/api/users/", headers=super_admin).text
    assert "totp_secret" not in users and "totp_recovery" not in users
