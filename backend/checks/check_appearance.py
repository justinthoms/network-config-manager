# Copyright (c) 2026 Justin Thomas. Licensed under the MIT License (see LICENSE).
# Network Config Manager™ and NCM™ are trademarks of Justin Thomas.

"""Per-user appearance (2.7): six looks, saved per user, default set by a Super Admin."""


def test_user_picks_a_look_and_follows_default(client, super_admin, make_user):
    _, op = make_user("operator")
    r = client.get("/api/ui/appearance", headers=op).json()
    assert r["look"] == "classic-light" and r["chosen"] is None and len(r["looks"]) == 6 and not r["can_set_default"]
    assert client.put("/api/ui/appearance", headers=op, json={"look": "noc"}).json()["look"] == "noc"
    assert client.put("/api/ui/appearance", headers=op, json={"look": "neon"}).status_code == 422
    # a default set by the Super Admin applies to users who have not chosen
    assert client.put("/api/ui/appearance/default", headers=op, json={"look": "bento"}).status_code == 403
    assert client.put("/api/ui/appearance/default", headers=super_admin, json={"look": "paper"}).json()["default"] == "paper"
    assert client.get("/api/ui/appearance", headers=op).json()["look"] == "noc"            # own choice wins
    r = client.put("/api/ui/appearance", headers=op, json={"look": None}).json()            # back to the default
    assert r["look"] == "paper" and r["chosen"] is None
    _, viewer = make_user("viewer")
    assert client.get("/api/ui/appearance", headers=viewer).json()["look"] == "paper"
    client.put("/api/ui/appearance/default", headers=super_admin, json={"look": "classic-light"})


def test_page_carries_all_looks():
    from pathlib import Path
    html = (Path(__file__).resolve().parents[1] / "app" / "web" / "index.html").read_text()
    for look in ("classic-light", "classic-dark", "noc", "paper", "topology", "bento"):
        assert f"'{look}'" in html
    for fn in ("function ovNoc", "function ovPaper", "async function ovTopology", "async function ovBento", "function renderLookPicker"):
        assert fn in html
