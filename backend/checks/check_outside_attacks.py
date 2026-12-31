# Copyright (c) 2026 Justin Thomas. Licensed under the MIT License (see LICENSE).
# Network Config Manager™ and NCM™ are trademarks of Justin Thomas.

"""Attacks by someone without an account (2.10 review)."""
import re
import threading
import time

import pytest

from app.api import auth
from app.core.config import settings
from app.core.security import LoginLimiter
from app.models.audit import AuditLog
from app.models.user import User
from checks.ncm_fixtures import ADMIN_PASSWORD, USER_PASSWORD

OPEN = {("POST", "/api/auth/login"), ("GET", "/api/cloud/gdrive/callback"), ("GET", "/api/meta/vendors"), ("GET", "/api/meta/vendor-logos"), ("GET", "/")}


def test_every_route_needs_a_login(client):
    """A new route without a permission check fails here."""
    from app.main import app
    from fastapi.openapi.utils import get_openapi
    paths = get_openapi(title="x", version="1", routes=app.routes)["paths"]
    assert len(paths) > 120
    found = set()
    for p, methods in paths.items():
        for m in methods:
            for h in ({}, {"Authorization": "Bearer ncm_" + "A" * 43}):
                r = client.request(m.upper(), re.sub(r"\{[^}]+\}", "1", p), headers=h, json=None if m == "get" else {}, follow_redirects=False)
                if r.status_code not in (401, 403):
                    found.add((m.upper(), p))
    assert found <= OPEN, found - OPEN


@pytest.mark.parametrize("path,headers", [("/api/auth/login", {}), ("/api/auth/login", {"Authorization": "Bearer x"}), ("/api/devices/", {})])
def test_large_body_is_refused_without_login(client, path, headers):
    r = client.post(path, content=b'{"username":"' + b"a" * 200_000 + b'"}', headers={"content-type": "application/json", **headers})
    assert r.status_code == 413
    sent = []

    def chunks():                                              # no Content-Length: counted while it arrives
        for _ in range(1000):
            sent.append(1)
            yield b"a" * 10_000
    assert client.post(path, content=chunks(), headers={"content-type": "application/json", **headers}).status_code in (400, 413)


def test_parallel_guesses_get_no_extra_tries():
    lim, tried = LoginLimiter(), []
    go = threading.Barrier(40)

    def one():
        go.wait()
        if not lim.attempt("victim", "198.51.100.7"):
            tried.append(1)
            time.sleep(0.05)                                   # the password check
    ts = [threading.Thread(target=one) for _ in range(40)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert len(tried) == settings.login_max_attempts


def test_one_ipv6_network_is_one_source():
    lim = LoginLimiter()
    for i in range(settings.login_max_attempts * 4):
        assert not lim.attempt(f"user{i}", f"2001:db8:1:1::{i:x}")
    assert lim.attempt("other", "2001:db8:1:1:ffff::1") and not lim.attempt("other", "2001:db8:1:2::1")


def test_stranger_cannot_lock_out_an_admin(client, db, monkeypatch):
    src = {"ip": "10.1.1.10"}
    monkeypatch.setattr(auth, "_ip", lambda request: src["ip"])
    login = lambda pw, name="admin": client.post("/api/auth/login", json={"username": name, "password": pw}).status_code  # noqa: E731
    assert login(ADMIN_PASSWORD) == 200                        # the admin's own address is known now
    src["ip"] = "203.0.113.9"
    codes = [login("wrong") for _ in range(8)]
    assert codes.count(401) == settings.login_max_attempts and codes[-1] == 429
    assert login(ADMIN_PASSWORD) == 429                        # still locked for the stranger
    src["ip"] = "10.1.1.10"
    assert login(ADMIN_PASSWORD) == 200
    # and the known address gets no unlimited tries either
    codes = [login("wrong") for _ in range(8)]
    assert codes.count(401) == settings.login_max_attempts and codes[-1] == 429


def test_blocked_attempts_do_not_fill_the_audit_log(client, db, monkeypatch):
    monkeypatch.setattr(auth, "_ip", lambda request: "203.0.113.77")
    count = lambda: db.query(AuditLog).filter(AuditLog.source_ip == "203.0.113.77").count()  # noqa: E731
    for i in range(120):
        client.post("/api/auth/login", json={"username": f"nobody{i}", "password": "x"})
    assert count() <= settings.login_max_attempts * 4 + 1


def test_stolen_session_cannot_guess_the_password(client, make_user, db):
    uid, hdr = make_user("viewer")
    codes = [client.patch("/api/auth/me", headers=hdr, json={"current_password": f"Guess-{i}", "new_password": "Another-Pass-88"}).status_code for i in range(8)]
    assert codes.count(400) == settings.login_max_attempts and codes[-1] == 429
    from app.core.security import login_limiter
    login_limiter.clear()
    r = client.patch("/api/auth/me", headers=hdr, json={"current_password": USER_PASSWORD, "new_password": "Another-Pass-88"})
    assert r.status_code == 200, r.text
    assert db.query(User).count()


def test_updates_only_over_https():
    from app.services.updater import _allowed_host
    assert _allowed_host("https://codeload.github.com/x") and not _allowed_host("http://codeload.github.com/x")
    assert not _allowed_host("https://github.com.evil.example/x") and not _allowed_host("file:///etc/passwd")


def test_vulnerability_text_is_cleaned():
    from app.services.vulns import parse_cve
    bad = "<img src=x onerror=alert(1)>"
    c = parse_cve({"id": bad, "published": bad, "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": bad, "baseSeverity": bad}}]}})
    assert c["score"] is None and c["severity"] is None


def test_hostile_device_text_is_fast():
    from app.services import configstate
    t = time.monotonic()
    configstate.last_edit("cisco", "! Last configuration change at " + " " * 100_000 + "x")
    configstate.compare("a\n" + " " * 100_000 + "x", "b\n" + "#" * 100_000 + " x")
    n, _ = configstate.compare("\n".join(f"line {i % 7}" for i in range(20_000)), "\n".join(f"row {i % 5}" for i in range(20_000)))
    assert n == 40_000 and time.monotonic() - t < 3
